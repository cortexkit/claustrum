use super::*;
use crate::federation::{NewRemoteRecord, VAULT_TRANSFER_ID};
use crate::hub_counters::HubGeneration;
use crate::oauth::OAuthCredential;
use crate::store::taxonomy_tests::rig;
use crate::test_support::TestTempDir;

const HERE: &str = "fed-computer:11111111111111111111111111111111";
const STUDIO: &str = "fed-computer:0123456789abcdef0123456789abcdef";
const LAPTOP: &str = "fed-computer:fedcba9876543210fedcba9876543210";
const LOGIN: &str = "oauth:anthropic";
const PRIVATE: &str = "11111111-0000-4000-8000-000000000000:private";
const COMPANY: &str = "11111111-0000-4000-8000-000000000000:company";

/// A vault that can take the login lists of other computers.
fn sharing(tag: &str, seed: u8) -> (TestTempDir, EncryptedStore) {
    let (root, store) = rig(tag, seed);
    store
        .set_federation_self_member_audited(HERE, AuditCtx::vault(AuditOp::FederationSelfSet))
        .unwrap();
    let key = VaultRecord::new_static(
        CredentialKind::KemKey,
        "operator",
        crate::kem::generate_key().unwrap().into_bytes(),
        None,
    );
    store
        .create_audited(VAULT_TRANSFER_ID, &key, AuditCtx::admin(AuditOp::Put))
        .unwrap();
    (root, store)
}

fn identity(account_id: Option<&str>, person_id: Option<&str>) -> RecordIdentity {
    RecordIdentity {
        account_id: account_id.map(str::to_owned),
        person_id: person_id.map(str::to_owned),
        ..Default::default()
    }
}

fn row(id: &str, adapter: &str, identity: RecordIdentity) -> RemoteWatchRow {
    RemoteWatchRow {
        credential_id: id.into(),
        state: RemoteHomeState::Active,
        refresh_adapter: Some(adapter.into()),
        identity,
        categories: Vec::new(),
        provider_ids: None,
        detected_plan: None,
        home_version: 1,
        condition: None,
        resource: None,
    }
}

fn claude(account_id: Option<&str>) -> RemoteWatchRow {
    row(LOGIN, "anthropic", identity(account_id, None))
}

/// The login list of `home`, taken as the vault takes it from the hub.
fn share(store: &EncryptedStore, home: &str, generation: i64, rows: &[RemoteWatchRow]) {
    let key = store.meta(VAULT_TRANSFER_ID).unwrap();
    let apply = HubLoginApply {
        home_member: home,
        recipient_member: HERE,
        pairing_id: "pair",
        generation: HubGeneration::new(generation).unwrap(),
        recipient_key_incarnation: key.incarnation.as_deref().unwrap(),
        recipient_key_record_version: key.record_version,
        moved_from_here: &BTreeMap::new(),
        earlier_homes: &BTreeMap::new(),
    };
    let mode = HubLoginApplyMode::NewSnapshot {
        rows,
        retained_ids: &[],
    };
    store
        .apply_hub_login_audited(&apply, mode, || true)
        .unwrap()
        .expect("the list is taken");
}

fn sign_in(store: &EncryptedStore, id: &str, adapter: &str, identity: RecordIdentity) {
    let login = VaultRecord::new_oauth(
        "test",
        adapter,
        OAuthCredential {
            access_token: "access".to_string().into(),
            refresh_token: "refresh".to_string().into(),
            expires_at_ms: None,
            token_url: String::new(),
            client_id: None,
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: vec![],
        },
        b"access".to_vec(),
    );
    store.create(id, &login.with_identity(identity)).unwrap();
}

fn hidden(store: &EncryptedStore) -> Vec<(String, String)> {
    store
        .hidden_logins()
        .unwrap()
        .into_iter()
        .map(|login| (login.credential_id, login.home_member))
        .collect()
}

fn status(store: &EncryptedStore) -> serde_json::Value {
    use crate::admin_ops::{apply, AdminOpBody, ADMIN_OP_SCHEMA_V1};

    let op = AdminOpBody::Status {
        v: ADMIN_OP_SCHEMA_V1,
    };
    apply(
        store,
        op,
        "test",
        crate::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap()
}

fn on(home: &str) -> Vec<(String, String)> {
    vec![(LOGIN.to_owned(), home.to_owned())]
}

fn kept_accounts(store: &EncryptedStore) -> SkippedAccounts {
    store.with_raw_conn(read_accounts).unwrap()
}

#[test]
fn a_login_hidden_by_one_of_the_same_name_is_named_with_its_computer() {
    let (_root, store) = sharing("hidden-named", 71);
    sign_in(&store, LOGIN, "anthropic", identity(Some(COMPANY), None));
    share(&store, STUDIO, 1, &[claude(Some(PRIVATE))]);
    assert_eq!(hidden(&store), on(STUDIO));
    // The vault asks for the names of these computers, too.
    assert_eq!(
        store.shared_copy_homes().unwrap(),
        BTreeSet::from([STUDIO.to_owned()])
    );
    let unnamed = hidden_login_lines(&store.hidden_logins().unwrap());
    assert_eq!(
        unnamed,
        [
            "oauth:anthropic: a login of this name exists on another of your computers too and \
             isn't used here. With the same account on both, nothing is missing. To have both \
             logins, sign in to one of them under another name."
        ]
    );
    store
        .record_computer_names(&BTreeMap::from([(
            STUDIO.to_owned(),
            "Mac Studio".to_owned(),
        )]))
        .unwrap();
    let named = store.hidden_logins().unwrap();
    assert!(
        hidden_login_lines(&named)[0].contains("exists on Mac Studio too"),
        "{named:?}"
    );
    // Nothing about the account leaves the vault.
    assert_eq!(
        serde_json::to_value(&named).unwrap(),
        serde_json::json!([
            {"id": LOGIN, "home_computer": STUDIO, "home_computer_name": "Mac Studio"}
        ])
    );

    let status_reply = status(&store);
    assert_eq!(
        status_reply["hidden_logins"],
        serde_json::to_value(&named).unwrap()
    );
    assert_eq!(status_reply["status"], "ok");

    // Once the name is free, nothing hides the other login any more.
    store
        .remove_audited(LOGIN, AuditCtx::vault(AuditOp::Remove))
        .unwrap();
    assert!(hidden(&store).is_empty());
    assert!(status(&store).get("hidden_logins").is_none());
}

#[test]
fn the_same_account_is_named_only_while_the_login_here_does_not_work() {
    let (_root, store) = sharing("hidden-same", 72);
    sign_in(&store, LOGIN, "anthropic", identity(Some(PRIVATE), None));
    share(&store, STUDIO, 1, &[claude(Some(PRIVATE))]);
    assert!(hidden(&store).is_empty());
    for state in ["needs_reauth", "retired", "corrupt", "active"] {
        store
            .with_raw_conn(|conn| {
                conn.execute(
                    "UPDATE credentials SET state = ?1 WHERE credential_id = ?2",
                    [state, LOGIN],
                )
            })
            .unwrap();
        let expected = if state == "active" {
            Vec::new()
        } else {
            on(STUDIO)
        };
        assert_eq!(hidden(&store), expected, "{state}");
    }
    // Without the master key the vault can't know whose login is here.
    let without_key = store
        .with_raw_conn(|conn| hidden_logins_conn(conn, None))
        .unwrap();
    assert_eq!(without_key.len(), 1);
}

#[test]
fn an_account_that_is_unknown_or_only_similar_is_named() {
    let bare = PRIVATE.split(':').next().unwrap();
    let seat = |person| identity(Some("workspace"), person);
    let claude_id = |account| identity(account, None);
    for (case, (adapter, here, there, named)) in [
        ("anthropic", claude_id(None), claude_id(Some(PRIVATE)), true),
        ("anthropic", claude_id(Some(PRIVATE)), claude_id(None), true),
        ("anthropic", claude_id(None), claude_id(None), true),
        // One person with a private and a company login, and one that doesn't say which.
        (
            "anthropic",
            claude_id(Some(COMPANY)),
            claude_id(Some(PRIVATE)),
            true,
        ),
        (
            "anthropic",
            claude_id(Some(bare)),
            claude_id(Some(PRIVATE)),
            true,
        ),
        // Two people of one ChatGPT workspace.
        ("openai", seat(Some("first")), seat(Some("second")), true),
        ("openai", seat(Some("first")), seat(None), true),
        ("openai", seat(Some("first")), seat(Some("first")), false),
    ]
    .into_iter()
    .enumerate()
    {
        let (_root, store) = sharing(&format!("hidden-account-{case}"), 73);
        sign_in(&store, LOGIN, adapter, here);
        share(&store, STUDIO, 1, &[row(LOGIN, adapter, there)]);
        assert_eq!(!hidden(&store).is_empty(), named, "case {case}");
    }
}

#[test]
fn a_copy_hides_the_login_of_a_third_computer_but_not_that_of_its_own_home() {
    let (_root, store) = sharing("hidden-third", 74);
    share(&store, LAPTOP, 1, &[claude(Some(COMPANY))]);
    share(&store, STUDIO, 1, &[claude(Some(PRIVATE))]);
    assert_eq!(hidden(&store), on(STUDIO));
    share(&store, STUDIO, 2, &[claude(Some(COMPANY))]);
    assert!(hidden(&store).is_empty());

    // Added by hand, and then also in the list of the same computer.
    let (_root, store) = sharing("hidden-by-hand", 75);
    store
        .remote_add_audited(&NewRemoteRecord {
            provider_ids: Vec::new(),
            credential_id: LOGIN.into(),
            home_member: STUDIO.into(),
            refresh_adapter: Some("anthropic".into()),
            detected_plan: None,
            identity: Default::default(),
            home_version: 1,
            categories: Vec::new(),
        })
        .unwrap();
    share(&store, STUDIO, 1, &[claude(Some(PRIVATE))]);
    assert!(hidden(&store).is_empty());
}

#[test]
fn nothing_is_said_about_a_computer_that_no_longer_shares() {
    let (_root, store) = sharing("hidden-over", 76);
    sign_in(&store, LOGIN, "anthropic", identity(Some(COMPANY), None));
    let list = [claude(Some(PRIVATE))];
    share(&store, STUDIO, 1, &list);
    share(&store, LAPTOP, 1, &list);
    assert_eq!(kept_accounts(&store).len(), 2);

    // Another list without that login, and a computer that was removed or paired anew.
    share(&store, STUDIO, 2, &[]);
    assert_eq!(hidden(&store), on(LAPTOP));
    for keep_pairing in [None, Some("new-pair")] {
        share(&store, STUDIO, 3 + i64::from(keep_pairing.is_some()), &list);
        assert_eq!(hidden(&store).len(), 2);
        // The pairing that the list came under is still there, so nothing changes.
        store
            .remove_hub_login_home_audited(STUDIO, Some("pair"))
            .unwrap();
        assert_eq!(hidden(&store).len(), 2);
        store
            .remove_hub_login_home_audited(STUDIO, keep_pairing)
            .unwrap();
        assert_eq!(hidden(&store), on(LAPTOP));
        assert_eq!(kept_accounts(&store).len(), 1);
    }

    store.set_login_sharing_audited(false, "operator").unwrap();
    assert!(hidden(&store).is_empty());
    assert!(kept_accounts(&store).is_empty());
    // On again, the vault waits for the next list instead of telling the old one.
    store.set_login_sharing_audited(true, "operator").unwrap();
    assert!(hidden(&store).is_empty());
}

#[test]
fn only_a_hidden_login_whose_account_could_be_compared_is_opened() {
    let (_root, store) = sharing("hidden-opens", 77);
    sign_in(&store, LOGIN, "anthropic", identity(Some(PRIVATE), None));
    sign_in(&store, "oauth:xai", "xai", identity(Some("someone"), None));
    let opened = || CREDENTIAL_OPEN_COUNT.get();
    let before = opened();
    assert!(hidden(&store).is_empty());
    assert_eq!(opened(), before);
    share(&store, STUDIO, 1, &[claude(Some(PRIVATE))]);
    let before = opened();
    assert!(hidden(&store).is_empty());
    assert_eq!(opened() - before, 1);
}
