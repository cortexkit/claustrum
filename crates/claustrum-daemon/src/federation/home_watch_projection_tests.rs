use super::*;
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use credentials_core::federation::{MemberGrantSource, VAULT_TRANSFER_ID};
use credentials_core::key::MasterKey;
use credentials_core::oauth::OAuthCredential;
use credentials_core::record::CredentialKind;
use credentials_core::refresh_adapters::{HttpResponse, HttpTransport};
use credentials_core::store::SetCategoryMode;
use credentials_core::test_support::open_ready_sqlite;
use credentials_core::test_support::TestTempDir;

const MEMBER: &str = "fed-computer:aa11bb22cc33dd44ee55ff6600112233";
const OTHER: &str = "fed-computer:00000000000000000000000000000001";
const PAIRING: &str = "current-pair";

struct NoHttp;

#[async_trait::async_trait]
impl HttpTransport for NoHttp {
    async fn post(
        &self,
        _: &str,
        _: &[(&str, &str)],
        _: &str,
        _: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        panic!("an inventory projection must not contact a provider")
    }
}

pub(super) fn rig() -> (TestTempDir, HomeVault, rusqlite::Connection) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let root = TestTempDir::new(format!(
        "home-watch-projection-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let path = root.join("store.db");
    let descriptor = StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_string_lossy().into_owned(),
        },
    };
    let sqlite = open_ready_sqlite(&descriptor).unwrap();
    EncryptedStore::migrate(&sqlite).unwrap();
    let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([196; 32])).unwrap();
    let engine = RefreshEngine::new(Arc::new(store), vec![], Arc::new(NoHttp));
    let conn = rusqlite::Connection::open(path).unwrap();
    (root, HomeVault::new(Arc::new(engine)), conn)
}

pub(super) fn login() -> VaultRecord {
    let mut record = VaultRecord::new_oauth(
        "test",
        "anthropic",
        OAuthCredential {
            access_token: "watch-private-access".to_string().into(),
            refresh_token: "watch-private-refresh".to_string().into(),
            expires_at_ms: Some(0),
            token_url: String::new(),
            client_id: None,
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: vec![],
        },
        b"watch-private-payload".to_vec(),
    )
    .with_identity(RecordIdentity {
        account_id: Some("account".into()),
        email: None,
        org_name: Some("workspace".into()),
        ..Default::default()
    });
    record.detected_plan = Some(DetectedPlan {
        tier: Some("pro".into()),
        raw: Some("provider-pro".into()),
        observed_at_ms: 42,
    });
    record
}

fn category(store: &EncryptedStore, id: &str, name: &str) {
    store
        .set_categories_audited(
            id,
            SetCategoryMode::Set,
            &[name.into()],
            AuditCtx::admin(AuditOp::SetCategory),
        )
        .unwrap();
}

fn grant(store: &EncryptedStore, member: &str, pairing: &str, selector: MemberGrantSelector) {
    store
        .create_member_grant_audited(member, MemberGrantOperation::RemoteRead, &selector, pairing)
        .unwrap();
}

fn data_version(conn: &rusqlite::Connection) -> i64 {
    conn.query_row("PRAGMA data_version", [], |row| row.get(0))
        .unwrap()
}

#[test]
fn projection_lists_granted_needs_reauth_and_active_logins_without_writes() {
    let (_root, home, conn) = rig();
    let store = home.engine.store();
    let record = login();
    for id in [
        "oauth:z-active",
        "oauth:a-needs",
        "oauth:retired",
        "oauth:ungranted",
        "oauth:stale",
        "oauth:other",
        VAULT_TRANSFER_ID,
    ] {
        store.create(id, &record).unwrap();
    }
    store
        .overwrite_unconditional_audited("oauth:z-active", &record, AuditCtx::admin(AuditOp::Put))
        .unwrap();
    // Seed OAuth material under the reserved id to exercise the id fence separately
    // from the refreshability check that would already exclude a normal KEM key.
    for id in [
        "oauth:z-active",
        "oauth:a-needs",
        "oauth:retired",
        VAULT_TRANSFER_ID,
    ] {
        category(store, id, "llm-provider");
    }
    store.invalidate("oauth:a-needs").unwrap();
    store
        .retire_and_revoke_all_audited("oauth:retired", AuditCtx::admin(AuditOp::Invalidate))
        .unwrap();
    store
        .create(
            "apikey:static",
            &VaultRecord::new_static(
                CredentialKind::ApiKey,
                "test",
                b"watch-private-static".to_vec(),
                None,
            ),
        )
        .unwrap();
    grant(
        store,
        MEMBER,
        PAIRING,
        MemberGrantSelector::Category("llm-provider".into()),
    );
    grant(
        store,
        MEMBER,
        PAIRING,
        MemberGrantSelector::Exact("apikey:static".into()),
    );
    grant(
        store,
        MEMBER,
        "old-pair",
        MemberGrantSelector::Exact("oauth:stale".into()),
    );
    grant(
        store,
        OTHER,
        PAIRING,
        MemberGrantSelector::Exact("oauth:other".into()),
    );
    let mut no_oauth = record.clone();
    no_oauth.oauth = None;
    store.create("oauth:no-material", &no_oauth).unwrap();
    grant(
        store,
        MEMBER,
        PAIRING,
        MemberGrantSelector::Exact("oauth:no-material".into()),
    );
    let mut no_adapter = record.clone();
    no_adapter.refresh_adapter = None;
    store.create("oauth:no-adapter", &no_adapter).unwrap();
    grant(
        store,
        MEMBER,
        PAIRING,
        MemberGrantSelector::Exact("oauth:no-adapter".into()),
    );
    store.create("oauth:exact", &record).unwrap();
    store
        .set_providers_audited(
            "oauth:exact",
            credentials_core::store::SetProvidersMode::Set,
            &["openai".into(), "anthropic".into()],
            AuditCtx::admin(AuditOp::SetProviders),
        )
        .unwrap();
    category(store, "oauth:exact", "exact-only");
    grant(
        store,
        MEMBER,
        PAIRING,
        MemberGrantSelector::Exact("oauth:exact".into()),
    );

    let version = data_version(&conn);
    let audit = store.audit_tip().unwrap();
    let events = store.recent_auth_events(100).unwrap().len();
    let writes = store.subscribe_writes();
    let rows = home.remote_watch_projection(MEMBER, PAIRING).unwrap();
    assert_eq!(
        rows.iter()
            .map(|row| row.credential_id.as_str())
            .collect::<Vec<_>>(),
        ["oauth:a-needs", "oauth:exact", "oauth:z-active"]
    );
    assert_eq!(rows[0].state, RemoteHomeState::NeedsReauth);
    assert_eq!(rows[1].state, RemoteHomeState::Active);
    assert_eq!(rows[2].state, RemoteHomeState::Active);
    assert_eq!(rows[2].home_version, 2);
    for row in &rows {
        assert_eq!(
            row.home_version,
            store.meta(&row.credential_id).unwrap().record_version
        );
        assert_eq!(row.identity, record.identity);
        assert_eq!(row.detected_plan, record.detected_plan);
        assert_eq!(row.refresh_adapter.as_deref(), Some("anthropic"));
    }
    assert_eq!(rows[0].categories, ["llm-provider"]);
    assert_eq!(rows[1].categories, ["exact-only"]);
    assert_eq!(rows[0].provider_ids, Some(vec![]));
    assert_eq!(
        rows[1].provider_ids,
        Some(vec!["anthropic".into(), "openai".into()])
    );
    let wire = remote_watch_logins_wire(&rows);
    assert_eq!(wire[0]["provider_ids"], json!([]));
    assert_eq!(wire[1]["provider_ids"], json!(["anthropic", "openai"]));
    assert_eq!(home.remote_watch_projection(MEMBER, PAIRING).unwrap(), rows);
    assert_eq!(data_version(&conn), version);
    assert_eq!(store.audit_tip().unwrap(), audit);
    assert_eq!(store.recent_auth_events(100).unwrap().len(), events);
    assert!(!writes.has_changed().unwrap());

    let incarnation = home
        .require_grant(MEMBER, PAIRING, "oauth:a-needs")
        .unwrap();
    let refusal = home
        .require_eligible(MEMBER, "oauth:a-needs", &incarnation)
        .unwrap_err();
    assert_eq!(
        refusal.body(),
        json!({"code":"needs_reauth", "class":"auth_required"})
    );
}

#[test]
fn projection_without_a_remote_read_grant_is_empty_and_quiet() {
    let (_root, home, conn) = rig();
    let store = home.engine.store();
    store.create("oauth:login", &login()).unwrap();
    category(store, "oauth:login", "llm-provider");
    store
        .create_member_grant_audited(
            MEMBER,
            MemberGrantOperation::SecretUse,
            &MemberGrantSelector::None,
            PAIRING,
        )
        .unwrap();
    let version = data_version(&conn);
    let writes = store.subscribe_writes();
    assert!(home
        .remote_watch_projection(MEMBER, PAIRING)
        .unwrap()
        .is_empty());
    assert!(store.recent_auth_events(100).unwrap().is_empty());
    assert_eq!(data_version(&conn), version);
    assert!(!writes.has_changed().unwrap());
}

fn watch_row() -> RemoteWatchRow {
    let record = login();
    RemoteWatchRow {
        credential_id: "oauth:login".into(),
        state: RemoteHomeState::Active,
        refresh_adapter: record.refresh_adapter,
        identity: record.identity,
        categories: vec!["llm-provider".into()],
        provider_ids: Some(vec!["anthropic".into()]),
        detected_plan: record.detected_plan,
        home_version: 7,
        condition: None,
        resource: None,
    }
}

#[test]
fn projection_wire_has_only_inventory_fields_with_token_identity_and_plan_shapes() {
    let row = watch_row();
    assert_eq!(
        remote_watch_logins_wire(std::slice::from_ref(&row)),
        [json!({
            "credential_id": "oauth:login",
            "state": "active",
            "refresh_adapter": "anthropic",
            "identity": {"account_id":"account", "org_name":"workspace"},
            "categories": ["llm-provider"],
            "provider_ids": ["anthropic"],
            "detected_plan": {"tier":"pro", "raw":"provider-pro", "observed_at_ms":42},
            "home_version": 7,
        })]
    );
    let mut unknown = row;
    unknown.detected_plan = None;
    unknown.provider_ids = Some(vec![]);
    unknown.state = RemoteHomeState::NeedsReauth;
    let wire = remote_watch_logins_wire(&[unknown]);
    assert!(wire[0].as_object().unwrap().contains_key("detected_plan"));
    assert!(wire[0]["detected_plan"].is_null());
    assert_eq!(wire[0]["state"], "needs_reauth");
    assert_eq!(wire[0]["provider_ids"], json!([]));
}

#[test]
fn projection_wire_keeps_combined_account_without_component_fields() {
    let mut row = watch_row();
    let person = "11111111-2222-4333-8444-555555555555";
    let org = "66666666-7777-4888-9999-000000000000";
    let combined = format!("{person}:{org}");
    row.identity.account_id = Some(combined.clone());
    row.identity.person_id = Some(person.into());
    row.identity.org_id = Some(org.into());
    let wire = remote_watch_logins_wire(&[row]);
    assert_eq!(
        wire[0]["identity"],
        json!({"account_id": combined, "org_name": "workspace"})
    );
}

#[test]
fn projection_comparison_ignores_refresh_version_and_plan_observation_time_only() {
    let original = vec![watch_row()];
    let mut observed = original.clone();
    observed[0].detected_plan.as_mut().unwrap().observed_at_ms += 1;
    assert!(remote_watch_lists_equal(&original, &observed));
    let mut versioned = original.clone();
    versioned[0].home_version += 1;
    assert!(remote_watch_lists_equal(&original, &versioned));
    let mut refreshed = original.clone();
    refreshed[0].home_version += 1;
    refreshed[0].detected_plan.as_mut().unwrap().observed_at_ms += 1;
    assert!(remote_watch_lists_equal(&original, &refreshed));
    assert!(remote_watch_lists_equal(&refreshed, &original));
    assert!(remote_watch_lists_equal(&[], &[]));
    assert!(!remote_watch_lists_equal(&original, &[]));

    let mut tier = refreshed.clone();
    tier[0].detected_plan.as_mut().unwrap().tier = Some("max".into());
    let mut raw = refreshed.clone();
    raw[0].detected_plan.as_mut().unwrap().raw = Some("provider-max".into());
    let mut category = refreshed.clone();
    category[0].categories = vec!["other".into()];
    let mut providers = refreshed.clone();
    providers[0].provider_ids = Some(vec!["openai".into()]);
    let mut adapter = refreshed.clone();
    adapter[0].refresh_adapter = Some("openai".into());
    let mut identity = refreshed.clone();
    identity[0].identity.account_id = Some("other".into());
    let mut state = refreshed.clone();
    state[0].state = RemoteHomeState::NeedsReauth;
    let mut id = refreshed.clone();
    id[0].credential_id = "oauth:other".into();
    let mut unknown = refreshed.clone();
    unknown[0].detected_plan = None;
    for changed in [
        tier, raw, category, providers, adapter, identity, state, id, unknown,
    ] {
        assert!(!remote_watch_lists_equal(&original, &changed));
    }
}

#[test]
fn projection_omits_unreadable_rows_without_quarantining_and_propagates_query_errors() {
    let (_root, home, conn) = rig();
    let store = home.engine.store();
    for id in ["oauth:good", "oauth:broken"] {
        store.create(id, &login()).unwrap();
        grant(
            store,
            MEMBER,
            PAIRING,
            MemberGrantSelector::Exact(id.into()),
        );
    }
    conn.execute(
        "UPDATE credentials SET envelope = X'00' WHERE credential_id = 'oauth:broken'",
        [],
    )
    .unwrap();
    let version = data_version(&conn);
    let rows = home.remote_watch_projection(MEMBER, PAIRING).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].credential_id, "oauth:good");
    assert_eq!(
        store.meta("oauth:broken").unwrap().state,
        RecordState::Active
    );
    assert_eq!(data_version(&conn), version);
    let writes = store.subscribe_writes();
    conn.execute_batch("ALTER TABLE credential_categories RENAME COLUMN category TO unavailable")
        .unwrap();
    let version = data_version(&conn);
    assert!(home.remote_watch_projection(MEMBER, PAIRING).is_err());
    assert_eq!(data_version(&conn), version);
    assert!(!writes.has_changed().unwrap());
}

#[test]
fn shared_grant_coverage_requires_member_pairing_operation_and_selector() {
    let (_root, home, conn) = rig();
    let store = home.engine.store();
    store.create("oauth:login", &login()).unwrap();
    category(store, "oauth:login", "llm-provider");
    let exact = MemberGrant {
        member_id: MEMBER.into(),
        pairing_id: PAIRING.into(),
        operation: MemberGrantOperation::RemoteRead,
        selector: MemberGrantSelector::Exact("oauth:login".into()),
        created_at_ms: 1,
        source: MemberGrantSource::Operator,
    };
    let covers = |grant: &MemberGrant| {
        remote_read_grant_covers(
            store,
            std::slice::from_ref(grant),
            MEMBER,
            PAIRING,
            "oauth:login",
        )
        .unwrap()
    };
    assert!(covers(&exact));
    let mut categorical = exact.clone();
    categorical.selector = MemberGrantSelector::Category("llm-provider".into());
    assert!(covers(&categorical));
    let mut other = exact.clone();
    other.member_id = OTHER.into();
    let mut stale = exact.clone();
    stale.pairing_id = "old-pair".into();
    let mut wrong_op = exact.clone();
    wrong_op.operation = MemberGrantOperation::TransferDeliver;
    let mut wrong_id = exact.clone();
    wrong_id.selector = MemberGrantSelector::Exact("oauth:other".into());
    let mut wrong_category = categorical.clone();
    wrong_category.selector = MemberGrantSelector::Category("other".into());
    let mut no_selector = exact.clone();
    no_selector.selector = MemberGrantSelector::None;
    for grant in [
        other,
        stale,
        wrong_op,
        wrong_id,
        wrong_category,
        no_selector,
    ] {
        assert!(!covers(&grant));
    }
    conn.execute_batch("ALTER TABLE credential_categories RENAME COLUMN category TO unavailable")
        .unwrap();
    assert!(remote_read_grant_covers(
        store,
        &[exact, categorical.clone()],
        MEMBER,
        PAIRING,
        "oauth:login"
    )
    .unwrap());
    assert!(
        remote_read_grant_covers(store, &[categorical], MEMBER, PAIRING, "oauth:login").is_err()
    );
}

const HOME: &str = "fed-computer:0123456789abcdef0123456789abcdef";
const WORKSPACE: &str = "workspace-synthetic-shared";

/// A ChatGPT sign-in whose access token names `person` the way OpenAI's claims do.
fn chatgpt_login(person: Option<&str>) -> VaultRecord {
    use base64::Engine as _;
    let mut auth = json!({"chatgpt_account_id": WORKSPACE});
    if let Some(person) = person {
        auth["chatgpt_user_id"] = json!(person);
        auth["user_id"] = json!(person);
    }
    let claims = json!({"https://api.openai.com/auth": auth, "exp": 4_102_444_800_i64});
    let body =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());
    let access = format!("e30.{body}.sig");
    VaultRecord::new_oauth(
        "test",
        "openai",
        OAuthCredential {
            access_token: access.clone().into(),
            refresh_token: "synthetic-chatgpt-refresh".to_string().into(),
            expires_at_ms: Some(4_102_444_800_000),
            token_url: String::new(),
            client_id: None,
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: vec![],
        },
        access.into_bytes(),
    )
    .with_identity(RecordIdentity {
        account_id: Some(WORKSPACE.into()),
        ..Default::default()
    })
}

/// Decode snapshot `logins` exactly as a receiving vault does, returning the accepted
/// rows and the ids of rows it refused.
fn receive(logins: Value) -> (Vec<RemoteWatchRow>, Vec<String>) {
    let logins = serde_json::from_value(logins).unwrap();
    let snapshot = crate::federation::hub_logins::decode_rows(HOME, "", logins, |_, _| {}).unwrap();
    (snapshot.rows, snapshot.retained_ids)
}

/// The person id a scoped listing on `store` shows for `id`, after granting `list`.
fn listed_person(store: &EncryptedStore, id: &str) -> Option<String> {
    use credentials_core::store::{
        DeclaredGrantSet, GrantOperation, ScopedInventoryCaller, SelectorKind,
    };
    store
        .create_read_grant_audited(
            "reserved",
            "person-reader",
            SelectorKind::Exact,
            id,
            GrantOperation::List,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    let list = store
        .scoped_inventory_snapshot(
            ScopedInventoryCaller::Principal {
                kind: "reserved",
                id: "person-reader",
            },
            &DeclaredGrantSet::empty(),
            false,
        )
        .unwrap()
        .unwrap()
        .list;
    let row = list.rows.into_iter().find(|row| row.id == id).unwrap();
    row.identity.unwrap().person_id
}

#[test]
fn a_shared_chatgpt_copy_carries_the_person_its_home_lists() {
    const SEAT: &str = "chatgpt:openai";
    const UNKNOWN: &str = "chatgpt:openai:unknown";
    let (_home_root, home, _) = rig();
    let home_store = home.engine.store();
    home_store
        .create(SEAT, &chatgpt_login(Some("person-synthetic-first")))
        .unwrap();
    home_store.create(UNKNOWN, &chatgpt_login(None)).unwrap();
    for id in [SEAT, UNKNOWN] {
        grant(
            home_store,
            MEMBER,
            PAIRING,
            MemberGrantSelector::Exact(id.into()),
        );
    }
    let rows = home.remote_watch_projection(MEMBER, PAIRING).unwrap();
    let wire = remote_watch_logins_wire(&rows);
    assert_eq!(
        wire[0]["identity"],
        json!({"account_id": WORKSPACE, "person_id": "person-synthetic-first"})
    );
    assert_eq!(wire[1]["identity"], json!({"account_id": WORKSPACE}));
    // The per-read token reply keeps its identity shape: the person travels only on
    // the shared-login list.
    assert_eq!(
        serde_json::to_value(FederatedIdentity::from(&rows[0].identity)).unwrap(),
        json!({"account_id": WORKSPACE})
    );

    let (received, refused) = receive(Value::Array(wire));
    assert!(refused.is_empty());
    let (_member_root, member, _) = rig();
    let member_store = member.engine.store();
    assert_eq!(
        member_store
            .remote_watch_apply_audited(
                HOME,
                PAIRING,
                &received,
                credentials_core::federation::RemoteWatchApplyMode::Full,
                &refused,
            )
            .unwrap()
            .inserted,
        2
    );
    assert_eq!(
        listed_person(member_store, SEAT).as_deref(),
        Some("person-synthetic-first")
    );
    assert_eq!(listed_person(member_store, UNKNOWN), None);
}

#[test]
fn a_shared_login_list_without_person_ids_still_decodes() {
    // An older home sends identity without the member at all.
    let (rows, refused) = receive(json!([{
        "credential_id": "chatgpt:openai", "state": "active", "refresh_adapter": "openai",
        "identity": {"account_id": WORKSPACE}, "categories": [], "provider_ids": [],
        "detected_plan": null, "home_version": 3,
    }]));
    assert!(refused.is_empty());
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].identity.account_id.as_deref(), Some(WORKSPACE));
    assert_eq!(rows[0].identity.person_id, None);
}

#[test]
fn a_malformed_home_person_id_is_dropped_but_the_copy_kept() {
    let login = |id: &str, adapter: &str, person: &str| {
        json!({
            "credential_id": id, "state": "active", "refresh_adapter": adapter,
            "identity": {"account_id": WORKSPACE, "person_id": person}, "categories": [],
            "provider_ids": [], "detected_plan": null, "home_version": 3,
        })
    };
    let (rows, refused) = receive(json!([
        // A control character would otherwise make the whole row invalid.
        login("chatgpt:openai:control", "openai", "person\nsynthetic"),
        login("chatgpt:openai:slash", "openai", "person/synthetic"),
        login("chatgpt:openai:valid", "openai", "person-synthetic-first"),
        login(
            "oauth:anthropic:claude",
            "anthropic",
            "person-synthetic-claude"
        ),
    ]));
    assert!(refused.is_empty(), "refused {refused:?}");
    let persons: Vec<_> = rows
        .iter()
        .map(|row| {
            (
                row.credential_id.as_str(),
                row.identity.person_id.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        persons,
        [
            ("chatgpt:openai:control", None),
            ("chatgpt:openai:slash", None),
            ("chatgpt:openai:valid", Some("person-synthetic-first")),
            ("oauth:anthropic:claude", None),
        ]
    );
    for row in &rows {
        assert_eq!(row.identity.account_id.as_deref(), Some(WORKSPACE));
    }
}

const MCP_ADDRESS: &str = "https://MCP.example.test:443/team%2fmcp?view=1";

#[test]
fn only_a_generic_mcp_login_sends_its_exact_server_address() {
    let (_root, home, _) = rig();
    let store = home.engine.store();
    let generic = "oauth:mcp:generic";
    let hosted = "oauth:notion";
    for (id, adapter, address) in [
        (generic, "mcp", Some(MCP_ADDRESS)),
        (hosted, "hosted-mcp", None),
        ("oauth:ordinary", "anthropic", None),
    ] {
        let mut record = login();
        record.refresh_adapter = Some(adapter.into());
        record.resource = address.map(str::to_owned);
        store.create(id, &record).unwrap();
        grant(
            store,
            MEMBER,
            PAIRING,
            MemberGrantSelector::Exact(id.into()),
        );
    }
    let rows = home.remote_watch_projection(MEMBER, PAIRING).unwrap();
    let cached = RemoteWatchProjection::new(
        store
            .home_watch_candidates_cached(&mut Default::default())
            .unwrap(),
    )
    .for_grants(
        store,
        &store
            .list_member_grants()
            .unwrap()
            .iter()
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert_eq!(rows, cached, "both candidate scans read the address");
    for row in remote_watch_logins_wire(&rows) {
        let expected = (row["credential_id"] == generic).then(|| json!(MCP_ADDRESS));
        // Omitted, never null, so an unchanged login keeps the bytes it had before.
        assert_eq!(row.get("resource"), expected.as_ref(), "{row}");
    }
}

#[test]
fn a_changed_server_address_alone_makes_the_login_list_new() {
    let mut row = watch_row();
    row.refresh_adapter = Some("mcp".into());
    let unknown = vec![row.clone()];
    row.resource = Some(MCP_ADDRESS.into());
    let known = vec![row.clone()];
    row.resource = Some("https://MCP.example.test:443/other".into());
    let moved = vec![row];
    assert!(remote_watch_lists_equal(&known, &known.clone()));
    assert!(!remote_watch_lists_equal(&unknown, &known));
    assert!(!remote_watch_lists_equal(&known, &moved));
}

#[test]
fn an_unusable_server_address_is_dropped_and_its_row_kept() {
    let login = |id: &str, adapter: &str, resource: Option<Value>| {
        let mut row = json!({
            "credential_id": id, "state": "active", "refresh_adapter": adapter,
            "identity": {}, "categories": [], "provider_ids": [],
            "detected_plan": null, "home_version": 3,
        });
        if let Some(resource) = resource {
            row["resource"] = resource;
        }
        row
    };
    let good = json!(MCP_ADDRESS);
    let bad = [
        json!(null),
        json!(7),
        json!([MCP_ADDRESS]),
        json!(""),
        json!("server.example.test/mcp"),
        json!("http://server.example.test/mcp"),
        json!("https://user@server.example.test/mcp"),
        json!("https://server.example.test/mcp#part"),
        json!(" https://server.example.test/mcp"),
        json!("https://server.example.test/mcp\n"),
    ];
    let mut logins = vec![
        login("oauth:mcp:good", "mcp", Some(good.clone())),
        // An older home sends no address, which is not an error to report.
        login("oauth:mcp:old-home", "mcp", None),
        login("oauth:notion", "hosted-mcp", Some(good.clone())),
        login("oauth:ordinary", "anthropic", Some(good)),
    ];
    for (index, value) in bad.iter().enumerate() {
        logins.push(login(
            &format!("oauth:mcp:bad-{index}"),
            "mcp",
            Some(value.clone()),
        ));
    }
    let total = logins.len();
    let logins = serde_json::from_value(Value::Array(logins)).unwrap();
    let snapshot = crate::federation::hub_logins::decode_rows(HOME, "", logins, |id, error| {
        panic!("{id} refused: {error}")
    })
    .unwrap();
    assert_eq!(snapshot.rows.len(), total);
    for row in &snapshot.rows {
        let kept = (row.credential_id == "oauth:mcp:good").then_some(MCP_ADDRESS);
        assert_eq!(row.resource.as_deref(), kept, "{}", row.credential_id);
        let dropped = !matches!(
            row.credential_id.as_str(),
            "oauth:mcp:good" | "oauth:mcp:old-home"
        );
        assert_eq!(
            snapshot.dropped_resources.contains(&row.credential_id),
            dropped,
            "{}",
            row.credential_id
        );
    }
}

/// Only the entry about this computer counts, and one that can't be read hides neither
/// the others nor the login itself.
#[test]
fn a_moved_login_names_the_move_away_from_this_very_computer() {
    let (own, other) = ("a".repeat(32), "b".repeat(32));
    let entry = |from: &str, id: char| json!({"from_box": from, "move_id": id.to_string().repeat(32), "sign_in_id": "5".repeat(32)});
    for (moved, found) in [
        (
            json!([entry(&other, '1'), entry(&own, '2')]),
            Some("2".repeat(32)),
        ),
        (json!([entry(&other, '1')]), None),
        (
            json!([{"from_box": own}, 7, entry(&own, '2')]),
            Some("2".repeat(32)),
        ),
        (json!([entry(&own, 'x')]), None),
        (json!({"from_box": own}), None),
        (json!(null), None),
    ] {
        let login = json!({
            "credential_id": "oauth:moved", "state": "active", "identity": {},
            "categories": [], "home_version": 1, "moved": moved,
        });
        let rows = vec![serde_json::from_value(login).unwrap()];
        let snapshot = crate::federation::hub_logins::decode_rows(HOME, &own, rows, |_, error| {
            panic!("{error}")
        })
        .unwrap();
        assert_eq!(snapshot.rows.len(), 1, "{moved}");
        let named = snapshot.moved_from_here.get("oauth:moved");
        assert_eq!(named.map(|moved| moved.move_id.clone()), found, "{moved}");
    }
}
