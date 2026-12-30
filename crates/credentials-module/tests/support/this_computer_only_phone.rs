//! `manage.set_this_computer_only` and `manage.secret_set_this_computer_only` on the phone
//! route: every rule is checked for a saved key and for a Fonso's secret, because the two
//! operations differ only in the row they name.

use super::super::sync_fixture::SECRET_NAME;
use super::*;

#[path = "this_computer_only_phone_samples.rs"]
mod recorded;

const LOCAL_PROGRAM: &str = "admin-password";
const LOGIN: &str = "oauth:anthropic:manage-kept-login";
/// This computer's sync box, which the sync fixture writes when it applies a list.
const OWN_BOX: &str = "cccccccccccccccccccccccccccccccc";

#[derive(Clone, Copy, Debug)]
enum Kind {
    Key,
    Secret,
}

const KINDS: [Kind; 2] = [Kind::Key, Kind::Secret];

impl Kind {
    fn op(self) -> &'static str {
        match self {
            Kind::Key => SET_THIS_COMPUTER_ONLY,
            Kind::Secret => SECRET_SET_THIS_COMPUTER_ONLY,
        }
    }

    fn domain(self) -> &'static str {
        match self {
            Kind::Key => "credential",
            Kind::Secret => "secret",
        }
    }

    /// The row the tests change. The sync fixture's other computers save the same name.
    fn name(self) -> &'static str {
        match self {
            Kind::Key => ID,
            Kind::Secret => SECRET_NAME,
        }
    }

    /// How a summary names that row.
    fn shown(self) -> &'static str {
        match self {
            Kind::Key => ROW,
            Kind::Secret => SECRET_NAME,
        }
    }

    /// Save the row on this computer.
    fn save(self, store: &EncryptedStore) {
        match self {
            Kind::Key => drop(key(store)),
            Kind::Secret => drop(secret(store, SECRET_NAME)),
        }
    }

    fn remove(self, store: &EncryptedStore) {
        match self {
            Kind::Key => drop(
                store
                    .remove_audited(ID, AuditCtx::admin(AuditOp::Remove))
                    .unwrap(),
            ),
            Kind::Secret => drop(
                store
                    .secret_operator_delete_audited(SECRET_NAME, "fixture")
                    .unwrap(),
            ),
        }
    }

    fn incarnation(self, store: &EncryptedStore) -> String {
        let target = match self {
            Kind::Key => store.manage_target(ID),
            Kind::Secret => store.manage_secret_target(SECRET_NAME),
        };
        match target.unwrap() {
            ManageTarget::Local { incarnation } => incarnation,
            other => panic!("{self:?} is not held here: {other:?}"),
        }
    }

    /// The set the phone read from the row's `sync.items`, as `{item_id, version}`.
    fn items(self, store: &EncryptedStore) -> Option<Value> {
        store
            .sync_items_for(self.domain(), self.name())
            .unwrap()
            .map(|items| serde_json::to_value(items).unwrap())
    }

    fn body(self, incarnation: &str, keep: bool, items: Option<Value>) -> Value {
        let mut body = match self {
            Kind::Key => json!({"credential_id":ID}),
            Kind::Secret => json!({"name":SECRET_NAME}),
        };
        body["incarnation"] = json!(incarnation);
        body["this_computer_only"] = json!(keep);
        if let Some(items) = items {
            body["items"] = items;
        }
        body
    }

    /// The request a phone builds from the row as it is now.
    fn request(self, store: &EncryptedStore, keep: bool) -> Value {
        let items = keep.then(|| self.items(store)).flatten();
        self.body(&self.incarnation(store), keep, items)
    }
}

/// Another computer publishes both rows, and this one receives them.
fn received(store: &EncryptedStore) {
    apply_copy_generation(store, ID, 0, 1);
}

/// This computer has a sync box, but no other computer has a row of these names.
fn sync_started(store: &EncryptedStore) {
    apply_copy_generation(store, KEY_ID, 2, 1);
}

/// What a refused or declined change must leave as it was.
#[derive(Debug, PartialEq)]
struct State {
    marked: bool,
    own_items: i64,
    delete_notes: i64,
    items: Option<Value>,
    audit: usize,
}

fn state(rig: &Rig, kind: Kind) -> State {
    let db = rusqlite::Connection::open(&rig.db).unwrap();
    let marked = match kind {
        Kind::Key => "SELECT this_computer_only FROM credentials WHERE credential_id = ?1",
        Kind::Secret => "SELECT this_computer_only FROM agent_secrets WHERE name = ?1",
    };
    State {
        marked: db
            .query_row(marked, [kind.name()], |row| row.get(0))
            .unwrap(),
        own_items: db
            .query_row(
                "SELECT count(*) FROM sync_owned_items WHERE domain = ?1 AND name = ?2",
                [kind.domain(), kind.name()],
                |row| row.get(0),
            )
            .unwrap(),
        delete_notes: db
            .query_row("SELECT count(*) FROM sync_replace_notes", [], |row| {
                row.get(0)
            })
            .unwrap(),
        items: kind.items(&rig.store),
        audit: audit_len(&rig.store),
    }
}

fn last_summary(rig: &Rig) -> String {
    requests(rig).last().expect("the phone was asked")["summary"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// The person is asked once to keep the row here and once to share it again, whatever
/// the safety level, and a decline leaves everything as it was.
#[tokio::test]
async fn the_phone_is_asked_in_both_directions_at_every_level() {
    for (index, level) in LEVELS.into_iter().enumerate() {
        for kind in KINDS {
            let at = format!("{kind:?} at {level:?}");
            let rig = rig(10 + index as u8);
            level.apply(&rig.store);
            received(&rig.store);
            for keep in [true, false] {
                let body = kind.request(&rig.store, keep);
                let before = state(&rig, kind);
                let asked = requests(&rig).len();
                let declined = refused(error_codes::OPERATOR_DECLINED, json!({"reason":"person"}));
                set_reply(&rig, Ok(declined));
                let reply = call(&rig, kind.op(), body.clone()).await;
                assert_eq!(code(&reply), "approval_declined", "{at} {keep}");
                assert_eq!(state(&rig, kind), before, "{at} {keep}");
                set_reply(&rig, Ok(confirmed()));
                let reply = call(&rig, kind.op(), body).await;
                assert_eq!(reply, json!({"this_computer_only":keep}), "{at}");
                assert_eq!(state(&rig, kind).marked, keep, "{at}");
                let sent = requests(&rig).split_off(asked);
                assert_eq!(sent.len(), 2, "{at} {keep}: one request for each call");
                for request in &sent {
                    assert_one_phone_request(request, kind.op());
                }
            }
        }
    }
}

/// Keeping a received copy here notes the owner's item for deletion. Keeping a row this
/// computer published retires its own item. Either way the name leaves sync.
#[tokio::test]
async fn keeping_a_synced_row_here_takes_it_out_of_sync_everywhere() {
    for kind in KINDS {
        for own in [false, true] {
            let at = format!("{kind:?} own={own}");
            let rig = rig(20);
            if own {
                sync_started(&rig.store);
                kind.save(&rig.store);
            } else {
                received(&rig.store);
            }
            let incarnation = kind.incarnation(&rig.store);
            let before = state(&rig, kind);
            assert_eq!(before.own_items, i64::from(own), "{at}");
            assert!(before.items.is_some(), "{at}");
            let body = kind.request(&rig.store, true);
            let reply = call(&rig, kind.op(), body).await;
            assert_eq!(reply, json!({"this_computer_only":true}), "{at}");
            assert_eq!(
                state(&rig, kind),
                State {
                    marked: true,
                    own_items: 0,
                    delete_notes: i64::from(!own),
                    items: None,
                    audit: before.audit + 1,
                },
                "{at}"
            );
            assert_eq!(kind.incarnation(&rig.store), incarnation, "{at}");
            assert_eq!(
                last_summary(&rig),
                format!(
                    "Keep {} on {THIS_NAME} only, and delete it from your other computers.",
                    kind.shown()
                ),
                "{at}"
            );
            let row = rig.store.read_audit(None).unwrap().pop().unwrap();
            assert_eq!(row.op, "set_this_computer_only", "{at}");
            assert_eq!(row.actor, format!("operator_device:fed-phone:{PHONE}"));

            let body = kind.request(&rig.store, false);
            let reply = call(&rig, kind.op(), body).await;
            assert_eq!(reply, json!({"this_computer_only":false}), "{at}");
            let shared = state(&rig, kind);
            assert!(!shared.marked && shared.own_items == 1, "{at}: {shared:?}");
            assert_eq!(
                last_summary(&rig),
                format!("Share {} with all your computers.", kind.shown()),
                "{at}"
            );
        }
    }
}

/// While the values differ nobody chose one: the other computers keep theirs, and the
/// question must not say that anything is deleted.
#[tokio::test]
async fn other_values_elsewhere_are_kept_and_the_question_says_so() {
    for kind in KINDS {
        let rig = rig(21);
        kind.save(&rig.store);
        received(&rig.store);
        let before = state(&rig, kind);
        assert_eq!(before.own_items, 1, "{kind:?}");
        let body = kind.request(&rig.store, true);
        assert_eq!(body["items"].as_array().unwrap().len(), 2, "{kind:?}");
        let reply = call(&rig, kind.op(), body).await;
        assert_eq!(reply, json!({"this_computer_only":true}), "{kind:?}");
        let after = state(&rig, kind);
        assert_eq!((after.own_items, after.delete_notes), (0, 0), "{kind:?}");
        assert_eq!(
            last_summary(&rig),
            format!(
                "Keep {} on {THIS_NAME} only. Your other computers keep their own keys of that name.",
                kind.shown()
            )
        );
    }
}

#[tokio::test]
async fn a_row_that_never_synced_is_only_marked() {
    for kind in KINDS {
        let rig = rig(22);
        kind.save(&rig.store);
        let body = kind.request(&rig.store, true);
        assert!(body.get("items").is_none(), "{kind:?}");
        let unnamed = ComputerNames::default();
        let caller = phone();
        let declined = refused(error_codes::OPERATOR_DECLINED, json!({"reason":"person"}));
        set_reply(&rig, Ok(declined));
        call_named(
            &rig,
            (&caller, Ok(roster())),
            unnamed,
            kind.op(),
            body.clone(),
        )
        .await;
        assert_eq!(
            last_summary(&rig),
            format!("Keep {} on the computer it was sent to only.", kind.shown())
        );
        set_reply(&rig, Ok(confirmed()));
        call(&rig, kind.op(), body).await;
        assert_eq!(
            last_summary(&rig),
            format!("Keep {} on {THIS_NAME} only.", kind.shown())
        );
        let after = state(&rig, kind);
        assert!(after.marked, "{kind:?}");
        assert_eq!((after.own_items, after.delete_notes), (0, 0), "{kind:?}");
    }
}

/// A value that is already there answers success without a question or an audit row, so
/// the same request sent again after a lost reply is harmless. The row must still be the
/// one the person saw.
#[tokio::test]
async fn a_value_that_is_already_there_answers_success_without_asking() {
    for kind in KINDS {
        let rig = rig(23);
        received(&rig.store);
        let share = kind.request(&rig.store, false);
        let before = state(&rig, kind);
        let reply = call(&rig, kind.op(), share).await;
        assert_eq!(reply, json!({"this_computer_only":false}), "{kind:?}");
        assert!(requests(&rig).is_empty(), "{kind:?}");
        assert_eq!(state(&rig, kind), before, "{kind:?}");

        let keep = kind.request(&rig.store, true);
        call(&rig, kind.op(), keep.clone()).await;
        let before = state(&rig, kind);
        let reply = call(&rig, kind.op(), keep.clone()).await;
        assert_eq!(reply, json!({"this_computer_only":true}), "{kind:?}");
        assert_eq!(requests(&rig).len(), 1, "{kind:?}: only the first asked");
        assert_eq!(state(&rig, kind), before, "{kind:?}");
        let mut other_row = keep;
        other_row["incarnation"] = json!(STALE);
        let reply = call(&rig, kind.op(), other_row).await;
        assert_eq!(code(&reply), "row_changed", "{kind:?}");
    }
}

/// Every refusal that comes before the question, with the row left as it was.
#[tokio::test]
async fn a_change_that_does_not_match_the_row_is_refused_before_the_phone_is_asked() {
    for kind in KINDS {
        let synced = rig(24);
        received(&synced.store);
        let local = rig(25);
        kind.save(&local.store);
        let good = kind.request(&synced.store, true);
        let changed = |edit: &dyn Fn(&mut Value)| {
            let mut body = good.clone();
            edit(&mut body);
            body
        };
        let mut local_with_items = kind.request(&local.store, true);
        local_with_items["items"] = good["items"].clone();
        let cases = [
            (
                &synced,
                changed(&|b| b["incarnation"] = json!(STALE)),
                "row_changed",
            ),
            (
                &synced,
                changed(&|b| b["items"][0]["version"] = json!(9)),
                "not_found",
            ),
            (
                &synced,
                changed(&|b| drop(b.as_object_mut().unwrap().remove("items"))),
                "invalid_params",
            ),
            (
                &synced,
                changed(&|b| b["items"] = json!([])),
                "invalid_params",
            ),
            (
                &synced,
                changed(&|b| b["this_computer_only"] = json!(false)),
                "invalid_params",
            ),
            (
                &synced,
                changed(&|b| b["this_computer_only"] = json!("true")),
                "invalid_params",
            ),
            (
                &synced,
                changed(&|b| drop(b.as_object_mut().unwrap().remove("this_computer_only"))),
                "invalid_params",
            ),
            (
                &synced,
                changed(&|b| drop(b.as_object_mut().unwrap().remove("incarnation"))),
                "invalid_params",
            ),
            (&synced, changed(&|b| b["v"] = json!(1)), "invalid_params"),
            (&local, local_with_items, "invalid_params"),
        ];
        for (rig, body, expected) in cases {
            let before = state(rig, kind);
            let reply = call(rig, kind.op(), body.clone()).await;
            assert_eq!(code(&reply), expected, "{kind:?} {body}: {reply}");
            assert!(requests(rig).is_empty(), "{kind:?} {body}");
            assert_eq!(state(rig, kind), before, "{kind:?} {body}");
        }
    }
}

/// The row is replaced, or its versions change, while the question is open: the change
/// refuses inside its transaction and the newer state stays.
#[tokio::test]
async fn a_row_that_changes_during_the_question_is_left_alone() {
    type Step = fn(Kind, &EncryptedStore);
    let cases: [(&str, Step, Step, &str); 3] = [
        (
            "replaced",
            |kind, store| kind.save(store),
            |kind, store| {
                kind.remove(store);
                kind.save(store);
            },
            "row_changed",
        ),
        (
            "synced",
            |kind, store| kind.save(store),
            |_, store| received(store),
            "statement_outdated",
        ),
        (
            "another version",
            |_, store| received(store),
            |_, store| apply_copy_generation(store, ID, 1, 1),
            "not_found",
        ),
    ];
    for kind in KINDS {
        for (index, (name, start, meanwhile, expected)) in cases.into_iter().enumerate() {
            let at = format!("{kind:?} {name}");
            let rig = rig_with(26 + index as u8, Some(Ok(confirmed())), |store, _| {
                Some(Box::new(move || meanwhile(kind, &store)) as Hook)
            });
            start(kind, &rig.store);
            let body = kind.request(&rig.store, true);
            let reply = call(&rig, kind.op(), body).await;
            assert_eq!(code(&reply), expected, "{at}: {reply}");
            assert_eq!(requests(&rig).len(), 1, "{at}");
            let after = state(&rig, kind);
            assert!(!after.marked && after.delete_notes == 0, "{at}: {after:?}");
        }
    }
}

/// The phone's route closes while the question to share the row again is open: nothing is
/// shared and no reply is sent.
#[tokio::test]
async fn a_route_closed_during_the_question_shares_nothing() {
    for kind in KINDS {
        let rig = rig_with(30, Some(Ok(confirmed())), |_, epochs| {
            Some(Box::new(move || {
                epochs.lock().unwrap().remove(&CHANNEL);
            }) as Hook)
        });
        kind.save(&rig.store);
        let mark = match kind {
            Kind::Key => json!({"op":"admin.set_this_computer_only","v":2,"credential_id":ID,
                "this_computer_only":true}),
            Kind::Secret => json!({"op":"admin.secret_set_this_computer_only","v":1,
                "name":SECRET_NAME,"this_computer_only":true}),
        };
        apply_op(&rig.store, mark);
        let before = state(&rig, kind);
        let body = kind.request(&rig.store, false);
        let reply = call_as(&rig, &phone(), Ok(roster()), kind.op(), body).await;
        assert_eq!(reply, None, "{kind:?}");
        assert_eq!(requests(&rig).len(), 1, "{kind:?}");
        assert_eq!(state(&rig, kind), before, "{kind:?}");
    }
}

/// Setting only takes a row out of sync, so it works while sync is off and the delete
/// notes wait. Sharing needs sync, and so does a request that doesn't say which it is.
#[tokio::test]
async fn keeping_works_while_sync_is_off_and_sharing_does_not() {
    for kind in KINDS {
        let rig = rig(31);
        received(&rig.store);
        let share = kind.request(&rig.store, false);
        let keep = kind.request(&rig.store, true);
        rig.store.record_secrets_sync(false).unwrap();
        let mut unsaid = keep.clone();
        unsaid.as_object_mut().unwrap().remove("this_computer_only");
        for body in [&share, &unsaid, &json!("malformed")] {
            let reply = call(&rig, kind.op(), body.clone()).await;
            assert_eq!(code(&reply), "sync_not_ready", "{kind:?} {body}");
        }
        assert!(requests(&rig).is_empty(), "{kind:?}");
        let reply = call(&rig, kind.op(), keep).await;
        assert_eq!(reply, json!({"this_computer_only":true}), "{kind:?}");
        let after = state(&rig, kind);
        assert!(
            after.marked && after.delete_notes == 1,
            "{kind:?}: {after:?}"
        );
        let reply = call(&rig, kind.op(), share).await;
        assert_eq!(code(&reply), "sync_not_ready", "{kind:?}");
    }
}

/// Save a login made in the browser and a secret only a local program can use. The login
/// never syncs. The secret syncs only under the id of its computer, which this vault was
/// never told. So neither can carry the mark.
fn never_shared(store: &EncryptedStore) {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial};
    let oauth = credentials_core::OAuthCredential {
        access_token: TOKEN_CANARY.to_owned().into(),
        refresh_token: TOKEN_CANARY.to_owned().into(),
        expires_at_ms: None,
        token_url: "https://example.invalid/token".into(),
        client_id: None,
        client_secret: None,
        mcp_token_auth: None,
        service_resource: None,
        scopes: Vec::new(),
    };
    let login = VaultRecord::new_oauth("test", "anthropic", oauth, KEY_CANARY.to_vec());
    store.create(LOGIN, &login).unwrap();
    store
        .set_secret_local_programs_audited(true, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap();
    let material = SecretMaterial::ApiKey(KEY_CANARY.to_vec().into());
    apply_op(
        store,
        json!({"op":"admin.secret_put","v":2,"name":LOCAL_PROGRAM,"kind":"local_program",
            "program":"sudo","use":"sudo_password","targets":[{"user":"root"}],
            "material_b64url":URL_SAFE_NO_PAD.encode(deposit_plaintext(&material).expose())}),
    );
}

/// The body that asks for a mark on the row of `kind` that [`never_shared`] saved.
fn never_shared_body(store: &EncryptedStore, kind: Kind, keep: bool) -> Value {
    let (field, name, target) = match kind {
        Kind::Key => ("credential_id", LOGIN, store.manage_target(LOGIN)),
        Kind::Secret => (
            "name",
            LOCAL_PROGRAM,
            store.manage_secret_target(LOCAL_PROGRAM),
        ),
    };
    let ManageTarget::Local { incarnation } = target.unwrap() else {
        panic!("{name} is held here");
    };
    json!({field:name,"incarnation":incarnation,"this_computer_only":keep})
}

#[tokio::test]
async fn a_row_that_sync_never_shares_cannot_carry_the_mark() {
    let rig = rig(32);
    never_shared(&rig.store);
    let before = audit_len(&rig.store);
    for kind in KINDS {
        for keep in [true, false] {
            let body = never_shared_body(&rig.store, kind, keep);
            let reply = call(&rig, kind.op(), body).await;
            assert_eq!(
                code(&reply),
                "this_computer_only_not_applicable",
                "{kind:?} {keep}"
            );
            assert_eq!(reply["error"]["class"], "permanent");
        }
    }
    assert!(requests(&rig).is_empty());
    assert_eq!(audit_len(&rig.store), before);
}
