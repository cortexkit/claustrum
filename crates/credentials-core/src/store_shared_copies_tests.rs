use super::*;
use crate::admin_approval::ApprovalContext;
use crate::admin_ops::{apply, AdminAuditOp, AdminOpBody, StoreMode, ADMIN_OP_SCHEMA_V1};
use crate::federation::{
    NewRemoteRecord, RemoteHomeState, RemoteRecordSource, RemoteWatchApplyMode, RemoteWatchRow,
};
use crate::store::taxonomy_tests::{api_record, rig};

const STUDIO: &str = "fed-computer:0123456789abcdef0123456789abcdef";
const LAPTOP: &str = "fed-computer:fedcba9876543210fedcba9876543210";
const LOGIN: &str = "oauth:anthropic";

fn row(id: &str, state: RemoteHomeState) -> RemoteWatchRow {
    RemoteWatchRow {
        credential_id: id.into(),
        state,
        refresh_adapter: Some("anthropic".into()),
        identity: Default::default(),
        categories: Vec::new(),
        provider_ids: None,
        detected_plan: None,
        home_version: 1,
        condition: None,
        resource: None,
    }
}

/// The login list of `home` as this vault gets it.
fn share(store: &EncryptedStore, home: &str, rows: &[RemoteWatchRow]) {
    store
        .remote_watch_apply_audited(home, "pair", rows, RemoteWatchApplyMode::Full, &[])
        .unwrap();
}

fn names(of: &[(&str, &str)]) -> BTreeMap<String, String> {
    of.iter()
        .map(|(member, name)| ((*member).to_owned(), (*name).to_owned()))
        .collect()
}

fn computer(store: &EncryptedStore) -> Option<String> {
    store.shared_copy(LOGIN).unwrap().unwrap().computer
}

fn lost_ids(store: &EncryptedStore) -> Vec<String> {
    store
        .lost_logins(now_ms())
        .unwrap()
        .into_iter()
        .map(|lost| lost.credential_id)
        .collect()
}

#[test]
fn only_an_id_that_lives_elsewhere_is_a_shared_copy() {
    let (_root, store) = rig("shared-copy-which", 61);
    store.create("apikey:zai", &api_record()).unwrap();
    share(&store, STUDIO, &[row(LOGIN, RemoteHomeState::Active)]);
    store
        .record_computer_names(&names(&[(STUDIO, "Mac Studio")]))
        .unwrap();

    let copy = store.shared_copy(LOGIN).unwrap().unwrap();
    assert_eq!(copy.computer.as_deref(), Some("Mac Studio"));
    assert_eq!(copy.source, RemoteRecordSource::HomeWatch);
    assert_eq!(copy.free_id.as_deref(), Some("oauth:anthropic:work"));
    for id in ["apikey:zai", "oauth:anthropic:work"] {
        assert_eq!(store.shared_copy(id).unwrap(), None, "{id}");
    }

    // A name that is taken here isn't suggested, whether by a login or by another copy.
    store.create("oauth:anthropic:work", &api_record()).unwrap();
    share(
        &store,
        LAPTOP,
        &[row("oauth:anthropic:personal", RemoteHomeState::Active)],
    );
    assert_eq!(
        store
            .shared_copy(LOGIN)
            .unwrap()
            .unwrap()
            .free_id
            .as_deref(),
        Some("oauth:anthropic:account2")
    );
}

#[test]
fn the_store_names_the_login_and_the_computer_when_it_refuses_a_save() {
    let (_root, store) = rig("shared-copy-guard", 62);
    share(&store, STUDIO, &[row(LOGIN, RemoteHomeState::Active)]);
    store
        .record_computer_names(&names(&[(STUDIO, "Mac Studio")]))
        .unwrap();
    let error = apply(
        &store,
        AdminOpBody::Store {
            v: ADMIN_OP_SCHEMA_V1,
            id: LOGIN.into(),
            record: Box::new(api_record()),
            audit_op: AdminAuditOp::Put,
            mode: StoreMode::Create,
            this_computer_only: None,
            items: None,
        },
        "test",
        ApprovalContext::Exempt,
    )
    .unwrap_err();
    assert_eq!(error.wire_code(), Some("credential_id_is_remote"));
    assert_eq!(
        error.to_string(),
        store.shared_copy(LOGIN).unwrap().unwrap().refusal()
    );
    assert!(
        error.to_string().contains("lives on Mac Studio."),
        "{error}"
    );
}

#[test]
fn a_name_that_cannot_be_shown_or_is_an_id_counts_as_unknown() {
    let (_root, store) = rig("shared-copy-names", 63);
    share(&store, STUDIO, &[row(LOGIN, RemoteHomeState::Active)]);
    for bad in [
        "",
        "  ",
        "Mac\nStudio",
        "Mac\u{202e}Studio",
        "0123456789abcdef0123456789abcdef",
        "0123456789ABCDEF0123456789ABCDEF",
        STUDIO,
    ] {
        store
            .record_computer_names(&names(&[(STUDIO, bad)]))
            .unwrap();
        assert_eq!(computer(&store), None, "{bad:?}");
        // The same for a value that something else wrote.
        store
            .with_raw_conn(|conn| {
                conn.execute(
                    "INSERT OR REPLACE INTO settings (name, value, updated_at_ms) VALUES (?1, ?2, 0)",
                    rusqlite::params![
                        COMPUTER_NAMES,
                        serde_json::to_string(&names(&[(STUDIO, bad)])).unwrap()
                    ],
                )
            })
            .unwrap();
        assert_eq!(computer(&store), None, "{bad:?}");
    }
    assert!(store
        .record_computer_names(&names(&[(STUDIO, "Mac Studio")]))
        .unwrap());
    assert_eq!(computer(&store).as_deref(), Some("Mac Studio"));
    // The same names again write nothing.
    assert!(!store
        .record_computer_names(&names(&[(STUDIO, "Mac Studio")]))
        .unwrap());
}

#[test]
fn a_name_stays_as_long_as_a_copy_needs_it() {
    let (_root, store) = rig("shared-copy-name-kept", 64);
    share(&store, STUDIO, &[row(LOGIN, RemoteHomeState::Active)]);
    store
        .record_computer_names(&names(&[(STUDIO, "Mac Studio"), (LAPTOP, "Laptop")]))
        .unwrap();
    // Connected Devices forgets a removed computer before the copies go.
    store.record_computer_names(&names(&[])).unwrap();
    assert_eq!(
        store.computer_names().unwrap(),
        names(&[(STUDIO, "Mac Studio")])
    );
    store.remove_hub_login_home_audited(STUDIO, None).unwrap();
    assert_eq!(
        store.lost_logins(now_ms()).unwrap()[0].computer.as_deref(),
        Some("Mac Studio")
    );
    store
        .record_computer_names(&names(&[(LAPTOP, "Laptop")]))
        .unwrap();
    assert_eq!(
        store.computer_names().unwrap(),
        names(&[(LAPTOP, "Laptop")])
    );
}

#[test]
fn the_logins_of_a_removed_computer_are_named_until_they_are_back() {
    let (_root, store) = rig("lost-logins", 65);
    let other = "oauth:anthropic:work";
    let rows = [
        row(LOGIN, RemoteHomeState::Active),
        row(other, RemoteHomeState::Active),
    ];
    share(&store, STUDIO, &rows);
    // A computer that is only paired anew shares its logins again.
    store
        .remove_hub_login_home_audited(STUDIO, Some("new-pair"))
        .unwrap();
    assert_eq!(lost_ids(&store), Vec::<String>::new());

    share(&store, STUDIO, &rows);
    store
        .record_computer_names(&names(&[(STUDIO, "Mac Studio")]))
        .unwrap();
    store.remove_hub_login_home_audited(STUDIO, None).unwrap();
    assert_eq!(lost_ids(&store), [LOGIN, other]);
    assert_eq!(
        lost_login_lines(&store.lost_logins(now_ms()).unwrap()),
        [
            "Mac Studio is no longer paired with this computer. These logins lived there and \
             are gone from here. You can sign in to them on this computer now:",
            "  oauth:anthropic: ck auth login --provider anthropic --id oauth:anthropic",
            "  oauth:anthropic:work: ck auth login --provider anthropic --id oauth:anthropic:work",
        ]
    );

    // Signed in here again, and shared by a third computer.
    store.create(LOGIN, &api_record()).unwrap();
    assert_eq!(lost_ids(&store), [other]);
    share(&store, LAPTOP, &[row(other, RemoteHomeState::Active)]);
    assert_eq!(lost_ids(&store), Vec::<String>::new());

    // A login that was back and was then removed on purpose isn't lost again.
    store
        .remove_audited(LOGIN, AuditCtx::vault(AuditOp::Remove))
        .unwrap();
    share(&store, LAPTOP, &[]);
    assert_eq!(lost_ids(&store), Vec::<String>::new());
}

#[test]
fn a_lost_login_is_named_for_just_under_ninety_days() {
    let (_root, store) = rig("lost-logins-time", 66);
    share(&store, STUDIO, &[row(LOGIN, RemoteHomeState::Active)]);
    store.remove_hub_login_home_audited(STUDIO, None).unwrap();
    let lost_at = store.lost_logins(now_ms()).unwrap()[0].lost_at_ms;
    let last = lost_at + 90 * 24 * 60 * 60 * 1000 - 1;
    assert_eq!(store.lost_logins(last).unwrap().len(), 1);
    assert!(store.lost_logins(last + 1).unwrap().is_empty());
}

/// Both ways take only the notice. A login that has the id by now stays.
#[test]
fn a_lost_login_that_nobody_wants_back_can_be_dropped() {
    let (_root, store) = rig("lost-logins-dropped", 65);
    let other = "oauth:anthropic:work";
    let both = [LOGIN, other].map(|id| row(id, RemoteHomeState::Active));
    share(&store, STUDIO, &both);
    assert!(!store.drop_lost_login(LOGIN).unwrap());
    store.remove_hub_login_home_audited(STUDIO, None).unwrap();

    let run = |op| apply(&store, op, "fixture", ApprovalContext::Exempt);
    let remove = |id: &str| {
        run(AdminOpBody::Remove {
            v: ADMIN_OP_SCHEMA_V1,
            id: id.into(),
            items: None,
        })
    };
    let drop_line = |id: &str| {
        run(AdminOpBody::LostLoginDrop {
            v: ADMIN_OP_SCHEMA_V1,
            credential_id: id.into(),
        })
    };
    let tip = store.audit_tip().unwrap();
    assert_eq!(remove(LOGIN).unwrap()["lost_login"], true);
    assert_eq!(lost_ids(&store), [other]);
    assert!(matches!(remove(LOGIN), Err(StoreOpError::NotFound)));
    assert_eq!(
        drop_line(other).unwrap(),
        serde_json::json!({ "dropped": true })
    );
    assert_eq!(lost_ids(&store), Vec::<String>::new());
    assert_eq!(store.audit_tip().unwrap(), tip);

    share(&store, STUDIO, &both);
    store.remove_hub_login_home_audited(STUDIO, None).unwrap();
    store.create(other, &api_record()).unwrap();
    assert!(matches!(drop_line(other), Err(StoreOpError::NotFound)));
    assert!(store.meta(other).is_ok());
}

#[test]
fn a_removed_computer_without_a_name_is_not_called_by_its_id() {
    let (_root, store) = rig("lost-logins-unnamed", 67);
    share(&store, STUDIO, &[row(LOGIN, RemoteHomeState::Active)]);
    store.remove_hub_login_home_audited(STUDIO, None).unwrap();
    let lines = lost_login_lines(&store.lost_logins(now_ms()).unwrap());
    assert!(
        lines[0].starts_with("Another of your computers is no longer paired"),
        "{lines:?}"
    );
    assert!(!lines.concat().contains("0123456789abcdef"), "{lines:?}");
}

#[test]
fn a_copy_says_that_its_login_ended_and_that_it_works_again() {
    let (_root, store) = rig("shared-copy-ended", 68);
    let ended = |store: &EncryptedStore| store.shared_copy(LOGIN).unwrap().unwrap().needs_sign_in;
    share(&store, STUDIO, &[row(LOGIN, RemoteHomeState::Active)]);
    assert!(!ended(&store));
    share(&store, STUDIO, &[row(LOGIN, RemoteHomeState::NeedsReauth)]);
    assert!(ended(&store));
    share(&store, STUDIO, &[row(LOGIN, RemoteHomeState::Active)]);
    assert!(!ended(&store));

    // Between two lists, a program that asks for a token learns it first.
    let incarnation = store.remote_record(LOGIN).unwrap().unwrap().incarnation;
    store
        .remote_record_apply_home_state(
            LOGIN,
            &incarnation,
            RemoteHomeState::NeedsReauth,
            "needs_reauth",
        )
        .unwrap();
    assert!(ended(&store));
    share(&store, STUDIO, &[row(LOGIN, RemoteHomeState::Active)]);
    assert!(!ended(&store));
}

#[test]
fn an_ended_copy_is_in_the_status_and_leaves_this_vault_healthy() {
    let (_root, store) = rig("shared-copy-status", 69);
    share(&store, STUDIO, &[row(LOGIN, RemoteHomeState::NeedsReauth)]);
    store
        .record_computer_names(&names(&[(STUDIO, "Mac Studio")]))
        .unwrap();
    store
        .remote_add_audited(&NewRemoteRecord {
            provider_ids: Vec::new(),
            credential_id: "oauth:xai".into(),
            home_member: LAPTOP.into(),
            refresh_adapter: Some("xai".into()),
            detected_plan: None,
            identity: Default::default(),
            home_version: 1,
            categories: Vec::new(),
        })
        .unwrap();
    let status = apply(
        &store,
        AdminOpBody::Status {
            v: ADMIN_OP_SCHEMA_V1,
        },
        "test",
        ApprovalContext::Exempt,
    )
    .unwrap();
    assert_eq!(status["status"], "ok");
    assert_eq!(status["needs_reauth_ids"], serde_json::json!([]));
    assert_eq!(
        status["remote_credentials"],
        serde_json::json!([
            {"id": LOGIN, "categories": [], "state": "needs_reauth", "home_computer": STUDIO,
             "home_computer_name": "Mac Studio", "needs_sign_in": true},
            {"id": "oauth:xai", "categories": [], "state": "active", "home_computer": LAPTOP},
        ])
    );
}
