//! What a saved sign-in records beside its tokens: the scopes an MCP server granted and
//! the time at which the person signed in.

use std::sync::Arc;

use super::taxonomy_tests::{rig, sqlite};
use super::*;
use crate::admin_ops::{AdminAuditOp, AdminOpBody, ADMIN_OP_SCHEMA_V1};
use crate::engine::RefreshEngine;
use crate::granted_scopes;
use crate::oauth::OAuthCredential;
use crate::refresh_adapters::{
    fixture::FixtureTransport, registered_refresh_adapters, HttpResponse,
};

const ID: &str = "oauth:mcp:server.example.test";
const OTHER_ID: &str = "oauth:mcp:other";
/// An earlier sign-in, far from any clock reading, so that a new one always differs.
const EARLIER: i64 = 1_000;

fn login() -> AuditCtx<'static> {
    AuditCtx::admin(AuditOp::Login)
}

fn mcp_record(adapter: &str, granted: Option<&[&str]>) -> VaultRecord {
    let mut record = VaultRecord::new_oauth(
        "login",
        adapter,
        OAuthCredential {
            access_token: "inert-access".to_owned().into(),
            refresh_token: "inert-refresh".to_owned().into(),
            expires_at_ms: None,
            token_url: match adapter {
                "mcp" => "https://issuer.example.test/token".into(),
                _ => "https://mcp.notion.com/token".into(),
            },
            client_id: Some("public-client".into()),
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: vec!["requested".into()],
        },
        b"inert-access".to_vec(),
    );
    if adapter == "mcp" {
        record.resource = Some("https://server.example.test/mcp".into());
    }
    record.granted_scopes = granted.map(|names| names.iter().map(|s| (*s).into()).collect());
    record
}

fn workspace_record() -> VaultRecord {
    let mut record = mcp_record("google-workspace", None);
    let oauth = record.oauth.as_mut().unwrap();
    oauth.client_secret = Some("inert-client-secret".to_owned().into());
    oauth.scopes = vec!["openid".into(), "email".into()];
    record.with_identity(RecordIdentity {
        account_id: Some("fixture-subject".into()),
        ..Default::default()
    })
}

fn signed_in_at(store: &EncryptedStore, id: &str) -> Option<i64> {
    store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT signed_in_at_ms FROM credentials WHERE credential_id = ?1",
                [id],
                |row| row.get(0),
            )
        })
        .unwrap()
}

/// Move the recorded sign-in into the past, so that no assertion depends on two clock
/// readings being different.
fn backdate(store: &EncryptedStore, id: &str) {
    store
        .fenced_write(|tx| {
            tx.execute(
                "UPDATE credentials SET signed_in_at_ms = ?2 WHERE credential_id = ?1",
                rusqlite::params![id, EARLIER],
            )
        })
        .unwrap();
}

async fn refresh(store: &Arc<EncryptedStore>, id: &str, scope: Option<serde_json::Value>) {
    let mut body = serde_json::json!({"access_token": "inert-renewed", "expires_in": 3600});
    if let Some(scope) = scope {
        body["scope"] = scope;
    }
    let http = FixtureTransport::new(vec![Ok(HttpResponse {
        status: 200,
        body: body.to_string().into_bytes(),
    })]);
    RefreshEngine::new(
        Arc::clone(store),
        registered_refresh_adapters(Default::default()),
        Arc::new(http),
    )
    .get_with_refresh_status(id, None, true)
    .await
    .unwrap();
}

/// The grant as each of its readers sees it: the sealed record and the plaintext copy.
fn grant(store: &EncryptedStore, id: &str) -> Option<Vec<String>> {
    let sealed = granted_scopes::for_record(&store.get(id).unwrap());
    let copy = store.meta(id).unwrap().mcp_granted_scopes;
    assert_eq!(
        sealed, copy,
        "the plaintext copy differs from the sealed grant"
    );
    let listed = store
        .list_meta()
        .unwrap()
        .into_iter()
        .find(|(row, _)| row == id)
        .unwrap()
        .1;
    assert_eq!(listed.mcp_granted_scopes, copy);
    copy
}

fn names(names: &[&str]) -> Option<Vec<String>> {
    Some(names.iter().map(|name| (*name).to_owned()).collect())
}

#[tokio::test]
async fn mcp_refresh_changes_the_grant_only_when_its_reply_names_scopes() {
    for (id, adapter) in [(ID, "mcp"), ("oauth:notion:work", "hosted-mcp")] {
        let (_root, store) = rig("sign-in", 84);
        let store = Arc::new(store);
        store
            .create_audited(id, &mcp_record(adapter, Some(&["read", "write"])), login())
            .unwrap();
        // Neither a reply without the member nor one that names nothing readable says
        // that the grant changed.
        for scope in [
            None,
            Some(serde_json::Value::Null),
            Some(serde_json::json!("")),
            Some(serde_json::json!(["admin"])),
            Some(serde_json::json!("ad\"min")),
        ] {
            refresh(&store, id, scope.clone()).await;
            assert_eq!(grant(&store, id), names(&["read", "write"]), "{scope:?}");
        }
        refresh(&store, id, Some(serde_json::json!("write admin write"))).await;
        assert_eq!(grant(&store, id), names(&["admin", "write"]));
        assert_eq!(store.get(id).unwrap().record_version, 7);
    }
}

#[tokio::test]
async fn mcp_record_without_a_grant_stays_unknown_until_the_server_names_one() {
    let (_root, store) = rig("sign-in", 85);
    let store = Arc::new(store);
    store
        .create_audited(ID, &mcp_record("mcp", None), login())
        .unwrap();
    assert_eq!(
        grant(&store, ID),
        None,
        "the request was served as the grant"
    );
    refresh(&store, ID, None).await;
    assert_eq!(grant(&store, ID), None);
    refresh(&store, ID, Some(serde_json::json!("read"))).await;
    assert_eq!(grant(&store, ID), names(&["read"]));
}

#[test]
fn mcp_and_own_client_grants_use_separate_columns() {
    let (root, store) = rig("sign-in", 86);
    let workspace = crate::google_workspace::DEFAULT_ID;
    store
        .create_audited(ID, &mcp_record("mcp", Some(&["read"])), login())
        .unwrap();
    store
        .create_audited(workspace, &workspace_record(), login())
        .unwrap();
    let rows = list_meta_read_only(&root.join("store.db")).unwrap();
    for (id, meta) in rows {
        assert_eq!(meta.own_client.is_some(), id == workspace, "{id}");
        assert_eq!(meta.mcp_granted_scopes.is_some(), id == ID, "{id}");
    }
    let served = |id: &str| granted_scopes::for_record(&store.get(id).unwrap());
    assert_eq!(served(ID), names(&["read"]));
    assert_eq!(served(workspace), names(&["email", "openid"]));
    // An MCP grant on a record of another kind is not a grant of that record.
    let mut other = mcp_record("notion-like", Some(&["read"]));
    assert_eq!(granted_scopes::for_record(&other), None);
    other.refresh_adapter = None;
    assert_eq!(granted_scopes::for_record(&other), None);
}

fn replace(
    store: &EncryptedStore,
    record: VaultRecord,
    keep: Option<bool>,
) -> Result<serde_json::Value, StoreOpError> {
    crate::admin_ops::apply(
        store,
        AdminOpBody::StoreWithIdentityPolicy {
            v: ADMIN_OP_SCHEMA_V1,
            id: ID.into(),
            record: Box::new(record),
            audit_op: AdminAuditOp::Login,
            clear_identity: false,
            keep_granted_scopes: keep,
            replace_account: None,
            items: None,
        },
        "operator",
        crate::admin_approval::ApprovalContext::Exempt,
    )
}

#[test]
fn mcp_replacement_that_must_keep_the_grant_refuses_a_loss_and_changes_nothing() {
    let (_root, store) = rig("sign-in", 87);
    store
        .create_audited(
            ID,
            &mcp_record("mcp", Some(&["read", "secret:write", "zones"])),
            login(),
        )
        .unwrap();
    let row = || {
        store
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT record_version, envelope, state, updated_at_ms, mcp_granted_scopes, \
                            signed_in_at_ms \
                       FROM credentials WHERE credential_id = ?1",
                    [ID],
                    |row| {
                        (0..6)
                            .map(|index| row.get::<_, rusqlite::types::Value>(index))
                            .collect::<rusqlite::Result<Vec<_>>>()
                    },
                )
            })
            .unwrap()
    };
    let (before, audit) = (row(), store.read_audit(None).unwrap());
    for lost in [
        // One name is gone, although another was added.
        (Some(&["added", "read", "zones"][..]), vec!["secret:write"]),
        // A grant that can't be read proves nothing was kept.
        (None, vec!["read", "secret:write", "zones"]),
    ] {
        let error = replace(&store, mcp_record("mcp", lost.0), Some(true)).unwrap_err();
        assert!(
            matches!(&error, StoreOpError::McpScopeNotGranted(missing) if *missing == lost.1),
            "{error:?}"
        );
        assert_eq!(error.wire_code(), Some("scope_not_granted"));
        assert_eq!(error.wire_class(), Some("permanent"));
        assert!(!error.to_string().contains("secret:write"), "{error}");
        assert_eq!(row(), before);
        assert_eq!(store.read_audit(None).unwrap(), audit);
    }
    // Only a lost name counts; without the member, not even that.
    let wider = ["added", "read", "secret:write", "zones"];
    replace(&store, mcp_record("mcp", Some(&wider)), Some(true)).unwrap();
    assert_eq!(grant(&store, ID), names(&wider));
    replace(&store, mcp_record("mcp", Some(&["read"])), None).unwrap();
    assert_eq!(grant(&store, ID), names(&["read"]));
    // An unknown stored grant has nothing that could be lost.
    replace(&store, mcp_record("mcp", None), None).unwrap();
    replace(&store, mcp_record("mcp", Some(&["zones"])), Some(true)).unwrap();
    assert_eq!(grant(&store, ID), names(&["zones"]));
}

#[tokio::test]
async fn sign_in_time_changes_with_a_sign_in_and_with_nothing_else() {
    let (_root, store) = rig("sign-in", 88);
    let store = Arc::new(store);
    let record = mcp_record("mcp", Some(&["read"]));
    store.create_audited(ID, &record, login()).unwrap();
    assert!(signed_in_at(&store, ID).is_some());

    backdate(&store, ID);
    refresh(&store, ID, None).await;
    refresh(&store, ID, Some(serde_json::json!("read write"))).await;
    store
        .set_identity_audited(
            ID,
            RecordIdentity {
                account_id: Some("fixture-account".into()),
                ..Default::default()
            },
            AuditCtx::admin(AuditOp::SetIdentity),
        )
        .unwrap();
    store.invalidate(ID).unwrap();
    store
        .reactivate_audited(ID, AuditCtx::admin(AuditOp::Reactivate))
        .unwrap();
    assert!(replace(&store, mcp_record("mcp", None), Some(true)).is_err());
    assert_eq!(signed_in_at(&store, ID), Some(EARLIER));

    // A replacement is a new sign-in, even one with the same tokens and scopes.
    store
        .overwrite_unconditional_audited(ID, &record, login())
        .unwrap();
    let replaced = signed_in_at(&store, ID);
    assert!(replaced.is_some_and(|at| at != EARLIER), "{replaced:?}");
    backdate(&store, ID);
    let hash = crate::store::payload_hash(record.payload.expose());
    store
        .overwrite_cas_audited(ID, &record, &hash, login())
        .unwrap();
    assert_ne!(signed_in_at(&store, ID), Some(EARLIER));
}

#[test]
fn sign_in_time_is_absent_for_imports_and_pasted_secrets() {
    let (_root, store) = rig("sign-in", 89);
    let import = AuditCtx::admin(AuditOp::Import);
    let record = mcp_record("mcp", None);
    store.create_audited(OTHER_ID, &record, import).unwrap();
    assert_eq!(signed_in_at(&store, OTHER_ID), None);
    // The imported tokens don't come from the sign-in that was stored before.
    store.create_audited(ID, &record, login()).unwrap();
    assert!(signed_in_at(&store, ID).is_some());
    store
        .overwrite_unconditional_audited(ID, &record, import)
        .unwrap();
    assert_eq!(signed_in_at(&store, ID), None);

    let key = VaultRecord::new_static(CredentialKind::ApiKey, "login", b"inert".to_vec(), None);
    for (id, op) in [("apikey:one", AuditOp::Put), ("apikey:two", AuditOp::Login)] {
        store.create_audited(id, &key, AuditCtx::admin(op)).unwrap();
        assert_eq!(signed_in_at(&store, id), None, "{id}");
    }
}

/// The time tells when the person was at the computer, so a caller that may only sign
/// or open with the credential must not learn it.
#[test]
fn sign_in_time_and_grant_are_listed_only_with_read_or_list() {
    let (_root, store) = rig("sign-in-disclosure", 90);
    let record = mcp_record("mcp", Some(&["read"]));
    store.create_audited(ID, &record, login()).unwrap();
    backdate(&store, ID);
    for (principal, operation, visible) in [
        ("reader", GrantOperation::Read, true),
        ("lister", GrantOperation::List, true),
        ("signer", GrantOperation::Sign, false),
        ("opener", GrantOperation::Open, false),
    ] {
        store
            .create_read_grant_audited(
                "reserved",
                principal,
                SelectorKind::Exact,
                ID,
                operation,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        let rows = store
            .list_scoped_snapshot("reserved", principal, &DeclaredGrantSet::empty())
            .unwrap()
            .rows;
        assert_eq!(rows.len(), 1, "{principal}");
        assert_eq!(
            rows[0].signed_in_at_ms,
            visible.then_some(EARLIER),
            "{principal}"
        );
        assert_eq!(rows[0].scopes.is_some(), visible, "{principal}");
    }
}

#[test]
fn sign_in_columns_stay_empty_for_rows_from_before_the_migration() {
    let (_root, sqlite) = sqlite("before-sign-in-columns", 90);
    migrate_through_for_test(&sqlite, SIGN_IN_SCHEMA_VERSION - 1).unwrap();
    let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([90; 32])).unwrap();
    // The writers must not name columns that this schema doesn't have yet.
    store
        .create_audited(ID, &mcp_record("mcp", None), login())
        .unwrap();
    assert_eq!(store.meta(ID).unwrap().mcp_granted_scopes, None);
    let sealed = store.get(ID).unwrap();
    EncryptedStore::migrate(&store.store).unwrap();
    assert_eq!(store.get(ID).unwrap(), sealed);
    assert_eq!(grant(&store, ID), None);
    assert_eq!(signed_in_at(&store, ID), None);
}

fn login_as(adapter: &str, account: Option<&str>) -> VaultRecord {
    let identity = account.map_or_else(RecordIdentity::default, |account| {
        let mut parts = account.split(':');
        RecordIdentity {
            account_id: Some(account.into()),
            person_id: parts.next().map(str::to_owned),
            org_id: parts.next().map(str::to_owned),
            org_name: Some(format!("team of {account}")),
            email: Some(format!("{account}@example.com")),
        }
    });
    let mut record = mcp_record(adapter, None).with_identity(identity);
    record.detected_plan = Some(crate::plan_detection::DetectedPlan {
        tier: account.map(|_| "pro".to_owned()),
        raw: Some("pro".into()),
        observed_at_ms: EARLIER,
    });
    record
}

fn sign_in_again(
    store: &EncryptedStore,
    id: &str,
    record: &VaultRecord,
    audit_op: AdminAuditOp,
    replace_account: Option<bool>,
) -> Result<serde_json::Value, StoreOpError> {
    crate::admin_ops::apply(
        store,
        AdminOpBody::StoreWithIdentityPolicy {
            v: ADMIN_OP_SCHEMA_V1,
            id: id.into(),
            record: Box::new(record.clone()),
            audit_op,
            clear_identity: false,
            keep_granted_scopes: None,
            replace_account,
            items: None,
        },
        "operator",
        crate::admin_approval::ApprovalContext::Exempt,
    )
}

/// The person has several accounts, and the browser may be signed in to any of them.
#[test]
fn a_sign_in_to_another_account_is_saved_only_after_a_yes() {
    const ANNA: &str = "11111111-1111-4111-8111-111111111111";
    const BEN: &str = "22222222-2222-4222-8222-222222222222";
    const ORG: &str = "33333333-3333-4333-8333-333333333333";
    const OTHER_ORG: &str = "44444444-4444-4444-8444-444444444444";
    let anna = format!("{ANNA}:{ORG}");
    let anna_elsewhere = format!("{ANNA}:{OTHER_ORG}");
    let ben = format!("{BEN}:{ORG}");
    let anna = Some(anna.as_str());
    let anna_elsewhere = Some(anna_elsewhere.as_str());
    let ben = Some(ben.as_str());
    use AccountDifference as Is;
    for (adapter, saved, signed_in, other) in [
        ("xai", Some("anna"), Some("ben"), Some(Is::Account)),
        ("xai", Some("anna"), Some("anna"), None),
        ("xai", None, Some("ben"), Some(Is::SavedUnknown)),
        ("xai", Some("anna"), None, None),
        // Many MCP servers never say whose login it is.
        ("mcp", None, None, None),
        ("anthropic", anna, ben, Some(Is::Account)),
        ("anthropic", Some(ANNA), ben, Some(Is::Account)),
        // One person can have a private and a company organization.
        ("anthropic", anna, anna_elsewhere, Some(Is::Organization)),
        ("anthropic", anna, anna, None),
        ("anthropic", Some(ANNA), anna, None),
        // Two addresses tell a person more than two workspaces without a name.
        ("openai", Some("desk"), Some("other"), Some(Is::Account)),
        ("openai", Some("desk"), Some("desk"), None),
    ] {
        let case = format!("{adapter} {saved:?} {signed_in:?}");
        let (_root, store) = rig("account-change", 88);
        let id = "oauth:example";
        store
            .create_audited(id, &login_as(adapter, saved), login())
            .unwrap();
        store
            .set_plan_since_audited(
                id,
                Some("max"),
                Some(EARLIER as u64),
                AuditCtx::admin(AuditOp::SetPlan),
            )
            .unwrap();
        let handle = mint_handle().unwrap();
        store
            .put_handle_hash(&handle.hash, id, AuditCtx::admin(AuditOp::MintHandle))
            .unwrap();
        let next = login_as(adapter, signed_in);
        let before = (store.get(id).unwrap(), store.read_audit(None).unwrap());

        let first = sign_in_again(&store, id, &next, AdminAuditOp::Login, None);
        if let Some(other) = other {
            let error = first.unwrap_err();
            let StoreOpError::AccountChanged(change) = &error else {
                panic!("{case}: {error:?}");
            };
            assert_eq!(change.difference, other, "{case}");
            assert_eq!(error.wire_code(), Some("account_changed"), "{case}");
            assert_eq!(error.wire_class(), Some("permanent"));
            let text = error.to_string();
            let names = match other {
                Is::Organization => |account: &str| format!("team of {account}"),
                _ => |account: &str| format!("{account}@example.com"),
            };
            for account in [saved, signed_in].into_iter().flatten() {
                assert!(text.contains(&names(account)), "{text}");
            }
            assert!(text.contains("--replace-account"), "{text}");
            let after = (store.get(id).unwrap(), store.read_audit(None).unwrap());
            assert_eq!(after, before, "{case}");

            sign_in_again(&store, id, &next, AdminAuditOp::Login, Some(true)).unwrap();
            // Nothing of the old account stays.
            let replaced = store.get(id).unwrap();
            assert_eq!(replaced.identity, next.identity, "{case}");
            let meta = store.meta(id).unwrap();
            assert_eq!((meta.plan_tier, meta.plan_tier_since_ms), (None, None));
        } else {
            first.unwrap_or_else(|error| panic!("{case}: {error}"));
            let kept = store.get(id).unwrap().identity.account_id;
            assert_eq!(kept.as_deref(), signed_in.or(saved), "{case}");
        }
        assert_eq!(store.get(id).unwrap().record_version, 2, "{case}");
        assert_eq!(store.resolve_handle(&handle.raw).unwrap(), id);
    }
}

/// Two people in one ChatGPT workspace have the same account id.
#[test]
fn a_colleague_in_the_same_workspace_is_another_account() {
    let seat = |person: Option<&str>| {
        let mut record = login_as("openai", Some("workspace"));
        record.identity.person_id = person.map(str::to_owned);
        record.identity.email = person.map(|person| format!("{person}@example.com"));
        record
    };
    for (saved, signed_in, asks) in [
        (Some("anna"), Some("ben"), true),
        (Some("anna"), Some("anna"), false),
        (Some("anna"), None, false),
        (None, Some("anna"), false),
    ] {
        let case = format!("{saved:?} {signed_in:?}");
        let (_root, store) = rig("account-seat", 91);
        let id = "chatgpt:openai";
        store.create_audited(id, &seat(saved), login()).unwrap();
        let next = seat(signed_in);
        let first = sign_in_again(&store, id, &next, AdminAuditOp::Login, None);
        if asks {
            let text = first.unwrap_err().to_string();
            assert!(
                text.starts_with(
                    "'chatgpt:openai' belongs to anna@example.com, but you signed in as \
                     ben@example.com. Both are in the same workspace. Nothing was saved."
                ),
                "{text}"
            );
            assert_eq!(store.get(id).unwrap().record_version, 1);
            sign_in_again(&store, id, &next, AdminAuditOp::Login, Some(true)).unwrap();
        } else {
            first.unwrap_or_else(|error| panic!("{case}: {error}"));
        }
        assert_eq!(store.get(id).unwrap().record_version, 2, "{case}");
    }
}

/// One person with a private and a company workspace has the same address in both.
#[test]
fn another_workspace_of_the_same_person_is_another_account() {
    let login_to = |workspace: &str| {
        let mut record = login_as("openai", Some(workspace));
        record.identity.person_id = Some("anna".into());
        record.identity.email = Some("anna@example.com".into());
        record.identity.org_name = None;
        record
    };
    let (_root, store) = rig("account-workspace", 93);
    let id = "chatgpt:openai";
    store
        .create_audited(id, &login_to("company"), login())
        .unwrap();
    let error =
        sign_in_again(&store, id, &login_to("private"), AdminAuditOp::Login, None).unwrap_err();
    assert!(
        error.to_string().starts_with(
            "'chatgpt:openai' belongs to another workspace than the one you signed in for."
        ),
        "{error}"
    );
}

/// The token of a login can say whose it is although the entry doesn't.
#[test]
fn an_import_asks_like_a_sign_in_and_keeps_nothing_of_the_old_account() {
    use base64::Engine as _;

    let imported = |workspace: &str| {
        let claims = serde_json::json!({
            "https://api.openai.com/auth": {"chatgpt_account_id": workspace},
        });
        let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims.to_string());
        let mut record = mcp_record("openai", None);
        record.oauth.as_mut().unwrap().access_token = format!("e30.{claims}.sig").into();
        record
    };
    let id = "chatgpt:openai";
    let (_root, store) = rig("account-import", 89);
    let mut saved = imported("first");
    store.create_audited(id, &saved, login()).unwrap();
    let import =
        |record: &VaultRecord, yes| sign_in_again(&store, id, record, AdminAuditOp::Import, yes);
    import(&imported("first"), None).unwrap();

    saved.identity.email = Some("first@example.com".into());
    saved.identity.account_id = Some("first".into());
    import(&saved, None).unwrap();
    let error = import(&imported("second"), None).unwrap_err();
    assert_eq!(error.wire_code(), Some("account_changed"));
    assert!(
        error.to_string().contains("the login you import"),
        "{error}"
    );
    assert_eq!(store.get(id).unwrap().identity, saved.identity);

    import(&imported("second"), Some(true)).unwrap();
    let identity = store.get(id).unwrap().identity;
    assert_eq!(identity.account_id.as_deref(), Some("second"));
    assert_eq!(identity.email, None);

    // An import that doesn't say whose login it is can't be compared.
    import(&mcp_record("openai", None), None).unwrap();
}

/// A one-year Claude login is signed in to again every year.
#[test]
fn a_long_lived_login_of_the_same_organization_is_renewed_without_a_question() {
    let account = "11111111-1111-4111-8111-111111111111:33333333-3333-4333-8333-333333333333";
    let year = |expires_at_ms: i64| {
        let mut record = login_as("anthropic", Some(account));
        record.expires_at_ms = Some(expires_at_ms);
        let oauth = record.oauth.as_mut().unwrap();
        oauth.refresh_token = String::new().into();
        oauth.expires_at_ms = Some(expires_at_ms);
        record
    };
    let (_root, store) = rig("account-year", 92);
    let id = "oauth:anthropic";
    store.create_audited(id, &year(1), login()).unwrap();
    assert!(store.get(id).unwrap().is_long_lived());
    sign_in_again(&store, id, &year(2), AdminAuditOp::Login, None).unwrap();
    assert_eq!(store.get(id).unwrap().expires_at_ms, Some(2));
}

/// Google may answer without a refresh token. The one of the old account must not be
/// kept for the new one.
#[test]
fn another_workspace_account_never_gets_the_old_refresh_token() {
    let id = "oauth:google-workspace";
    let (_root, store) = rig("workspace-account", 90);
    store
        .create_audited(id, &workspace_record(), login())
        .unwrap();
    let mut other = workspace_record();
    other.identity.account_id = Some("other-subject".into());
    let refused = sign_in_again(&store, id, &other, AdminAuditOp::Login, None).unwrap_err();
    assert_eq!(refused.wire_code(), Some("account_changed"));

    let mut incomplete = other.clone();
    incomplete.oauth.as_mut().unwrap().refresh_token = String::new().into();
    let refused =
        sign_in_again(&store, id, &incomplete, AdminAuditOp::Login, Some(true)).unwrap_err();
    assert_eq!(refused.wire_code(), Some("refresh_token_missing"));
    assert_eq!(store.get(id).unwrap().record_version, 1);

    sign_in_again(&store, id, &other, AdminAuditOp::Login, Some(true)).unwrap();
    let saved = store.get(id).unwrap();
    assert_eq!(saved.identity.account_id.as_deref(), Some("other-subject"));
}
