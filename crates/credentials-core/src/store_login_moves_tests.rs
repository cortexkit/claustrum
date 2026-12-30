//! Who may renew a login while it moves between two vaults.
//!
//! Every test uses two real stores. "May renew" is asked the way the engine does it: by
//! writing the renewal intent that has to exist before the provider is called.

use super::replacement::{ReplacementEvent, ReplacementOutcome, ReplacementState};
use super::*;
use crate::engine::{EngineError, RefreshEngine, EARLY_RENEWAL_LIMIT_MS};
use crate::engine_tests::{
    engine, open_store, tmp_descriptor, unexpired_oauth_record, StubAdapter,
};
use crate::federation::{
    RemoteHomeState, RemoteRecordSource, RemoteWatchApplyMode, RemoteWatchRow, VaultSharingMember,
    VAULT_TRANSFER_ID,
};
use crate::hub_counters::HubGeneration;
use crate::oauth::OAuthCredential;
use crate::test_support::TestTempDir;
use cortexkit_store::{StorageBackend, StorageDescriptor};

const ID: &str = "oauth:work";
const OLD: &str = "fed-computer:0123456789abcdef0123456789abcdef";
const NEW: &str = "fed-computer:fedcba9876543210fedcba9876543210";
const THIRD: &str = "fed-computer:11111111111111112222222222222222";
const PAIR: &str = "pairing-1";
const MOVE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SECOND_MOVE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const THIRD_MOVE: &str = "cccccccccccccccccccccccccccccccc";

fn login(refresh: &str) -> VaultRecord {
    VaultRecord::new_oauth(
        "ck-auth",
        "stub",
        OAuthCredential {
            access_token: format!("access-of-{refresh}").into(),
            refresh_token: refresh.to_string().into(),
            expires_at_ms: Some(now_ms() + 3_600_000),
            token_url: "https://t.test/token".into(),
            client_id: Some("client".into()),
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: vec![],
        },
        format!("access-of-{refresh}").into_bytes(),
    )
}

/// A vault that can be restarted: the store is closed, and its lease with it, and opened
/// again from the same file.
struct Vault {
    _root: TestTempDir,
    descriptor: StorageDescriptor,
    seed: u8,
    store: Option<EncryptedStore>,
}

impl Vault {
    fn new(seed: u8, member: &str) -> Self {
        let (root, descriptor) = tmp_descriptor();
        let store = open_store(&descriptor, seed);
        store
            .set_federation_self_member_audited(member, AuditCtx::vault(AuditOp::FederationSelfSet))
            .unwrap();
        Self {
            _root: root,
            descriptor,
            seed,
            store: Some(store),
        }
    }

    fn restart(&mut self) {
        self.store = None;
        self.store = Some(open_store(&self.descriptor, self.seed));
    }

    fn file(&self) -> std::path::PathBuf {
        let StorageBackend::Sqlite { path } = &self.descriptor.backend else {
            panic!("the vault is a file");
        };
        path.into()
    }

    /// A copy of the whole store as it is now.
    fn back_up(&mut self) {
        self.store = None;
        std::fs::copy(self.file(), self.file().with_extension("backup")).unwrap();
        self.restart();
    }

    fn put_back(&mut self) {
        self.store = None;
        for rest in ["store.db-wal", "store.db-shm"] {
            let _ = std::fs::remove_file(self.file().with_file_name(rest));
        }
        std::fs::copy(self.file().with_extension("backup"), self.file()).unwrap();
        self.restart();
    }

    /// Store the result of a renewal, as the engine does.
    fn renew(&self, refresh: &str) {
        let meta = self.meta(ID).unwrap();
        self.commit_refresh(
            ID,
            meta.record_version,
            &meta.incarnation.unwrap(),
            &login(refresh),
            None,
        )
        .unwrap();
    }

    fn sign_in(&self, refresh: &str) {
        self.overwrite_unconditional_audited(ID, &login(refresh), AuditCtx::admin(AuditOp::Login))
            .unwrap();
    }

    fn sign_in_name(&self) -> String {
        self.store
            .as_ref()
            .unwrap()
            .store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COALESCE(sign_in_id, incarnation) FROM credentials \
                     WHERE credential_id = ?1",
                    [ID],
                    |row| row.get(0),
                )
            })
            .unwrap()
    }

    fn refresh_token(&self) -> String {
        let login = self.get(ID).unwrap().oauth.unwrap();
        login.refresh_token.expose().to_string()
    }

    fn share_with(&self, member: &str) {
        self.reconcile_vault_sharing_audited(&[VaultSharingMember {
            member_id: member.into(),
            pairing_id: PAIR.into(),
        }])
        .unwrap();
    }

    fn copy_from(&self, home: &str) {
        self.remote_watch_apply_audited(
            home,
            PAIR,
            &[row(1)],
            RemoteWatchApplyMode::InsertOnly,
            &[],
        )
        .unwrap();
    }

    /// The renewal token this vault could send to the provider now, as its hash.
    fn may_renew(&self) -> Option<String> {
        let record = self.get(ID).ok()?;
        let hash = refresh_token_hash(record.oauth.as_ref()?.refresh_token.expose());
        self.open_intent(ID, record.record_version, &hash).ok()?;
        self.clear_intent(ID).unwrap();
        Some(hash)
    }

    fn ops(&self) -> Vec<String> {
        self.read_audit(None)
            .unwrap()
            .into_iter()
            .map(|entry| entry.op)
            .filter(|op| op.starts_with("login_move"))
            .collect()
    }
}

impl std::ops::Deref for Vault {
    type Target = EncryptedStore;
    fn deref(&self) -> &EncryptedStore {
        self.store.as_ref().expect("the vault is running")
    }
}

fn row(version: u64) -> RemoteWatchRow {
    RemoteWatchRow {
        credential_id: ID.into(),
        state: RemoteHomeState::Active,
        refresh_adapter: Some("stub".into()),
        identity: RecordIdentity::default(),
        categories: vec!["llm-provider".into()],
        provider_ids: Some(vec!["stub".into()]),
        detected_plan: None,
        home_version: version,
        condition: None,
        resource: None,
    }
}

/// The old home with the login and the new one with a copy of it, sharing both ways.
fn pair() -> (Vault, Vault) {
    let old = Vault::new(41, OLD);
    let new = Vault::new(42, NEW);
    old.create(ID, &login("first")).unwrap();
    old.set_categories_audited(
        ID,
        SetCategoryMode::Set,
        &["llm-provider".into()],
        AuditCtx::vault(AuditOp::SetCategory),
    )
    .unwrap();
    old.set_providers_audited(
        ID,
        SetProvidersMode::Set,
        &["stub".into()],
        AuditCtx::vault(AuditOp::SetProviders),
    )
    .unwrap();
    new.copy_from(OLD);
    old.share_with(NEW);
    new.share_with(OLD);
    (old, new)
}

fn begin(old: &EncryptedStore, move_id: &str) -> Result<LoginMoveOut, StoreOpError> {
    begin_to(old, move_id, NEW)
}

fn begin_to(old: &EncryptedStore, move_id: &str, to: &str) -> Result<LoginMoveOut, StoreOpError> {
    old.begin_login_move_audited(
        &NewLoginMove {
            move_id,
            credential_id: ID,
            to,
            drop_handles: false,
        },
        "operator",
    )
}

fn take(
    new: &EncryptedStore,
    sender: &str,
    move_id: &str,
    body: &LoginMoveBody,
) -> Result<IncomingLoginMove, StoreOpError> {
    new.take_login_move_audited(&LoginMoveTake {
        move_id,
        credential_id: ID,
        sender,
        pairing_id: PAIR,
        body,
    })
}

const REPLACEMENT: &str = "dddddddddddddddddddddddddddddddd";

fn replacement_notice(state: ReplacementState, at_ms: i64) -> ReplacementEvent {
    ReplacementEvent::new(REPLACEMENT.into(), at_ms, state).unwrap()
}

fn replace(vault: &Vault, state: ReplacementState) {
    assert_eq!(
        vault
            .apply_replacement(Some(&replacement_notice(state, 10)))
            .unwrap(),
        ReplacementOutcome::Applied
    );
}

fn run_fixture_sql(vault: &Vault, sql: &str) {
    vault.with_raw_conn(|conn| conn.execute_batch(sql)).unwrap();
}

fn fail_replacement_write(vault: &Vault) {
    run_fixture_sql(
        vault,
        "CREATE TRIGGER reject_notice BEFORE INSERT ON replacement_ledger \
         BEGIN SELECT RAISE(ABORT, 'fixture ledger write failure'); END;",
    );
    assert!(matches!(
        vault.apply_replacement(Some(&replacement_notice(ReplacementState::Replaced, 10))),
        Err(StoreOpError::Store(message)) if message.contains("fixture ledger write failure")
    ));
    assert!(vault.replacement_pending());
}

#[test]
fn replacement_refuses_prepared_begin_for_parked_pending_and_repaired_logins() {
    for (pending, repair) in [(false, false), (true, false), (false, true)] {
        let (old, new) = pair();
        new.check_login_move_ready(OLD, PAIR, ID).unwrap();
        if repair {
            run_fixture_sql(
                &old,
                "CREATE TABLE saved_envelope AS SELECT envelope FROM credentials; \
                 UPDATE credentials SET envelope = x'';",
            );
        }
        if pending {
            fail_replacement_write(&old);
        } else {
            replace(&old, ReplacementState::Replaced);
            replace(&old, ReplacementState::Kept);
        }
        if repair {
            run_fixture_sql(
                &old,
                "UPDATE credentials SET envelope = (SELECT envelope FROM saved_envelope);",
            );
        }
        let expected = if pending || repair {
            RecordState::Active
        } else {
            RecordState::NeedsReauth
        };
        assert_eq!(old.meta(ID).unwrap().state, expected);
        assert!(matches!(begin(&old, MOVE), Err(StoreOpError::NeedsReauth)));
        assert!(old.login_move_out(MOVE).unwrap().is_none());
        assert!(old.ops().is_empty(), "begin must not audit a move out");
        assert_eq!(old.meta(ID).unwrap().state, expected);
    }
}

#[test]
fn replacement_begin_keeps_the_cause_observed_before_a_later_keep() {
    let (old, _) = pair();
    replace(&old, ReplacementState::Replaced);
    let new = NewLoginMove {
        move_id: MOVE,
        credential_id: ID,
        to: NEW,
        drop_handles: false,
    };
    let begin = || {
        old.begin_login_move_with_cause(
            &new,
            "operator",
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
    };
    let first = begin().unwrap_err();
    replace(&old, ReplacementState::Kept);
    assert!(matches!(
        first,
        LoginMoveBeginError::Replacement(ReplacementLoginBlock::Held)
    ));
    assert!(matches!(
        begin(),
        Err(LoginMoveBeginError::Replacement(
            ReplacementLoginBlock::Fenced
        ))
    ));
    assert!(old.login_move_out(MOVE).unwrap().is_none());
    assert!(old.ops().is_empty(), "begin must not audit a move out");
}

#[test]
fn a_delivery_requires_a_recorded_attempt_even_if_the_update_returns_success() {
    let (old, _) = pair();
    let open = begin(&old, MOVE).unwrap();
    run_fixture_sql(
        &old,
        "CREATE TRIGGER skip_attempt BEFORE UPDATE OF last_attempt_at_ms ON login_moves \
         BEGIN SELECT RAISE(IGNORE); END;",
    );
    assert!(matches!(
        old.note_login_move_attempt(MOVE),
        Err(StoreOpError::Store(_))
    ));
    assert_eq!(old.login_move_out(MOVE).unwrap(), Some(open));
    run_fixture_sql(&old, "DROP TRIGGER skip_attempt;");
    assert!(old.note_login_move_attempt(MOVE).unwrap());
    assert!(old
        .login_move_out(MOVE)
        .unwrap()
        .unwrap()
        .last_attempt_at_ms
        .is_some());
}

#[test]
fn replacement_refuses_an_unsent_attempt_and_cancel_after_keep_leaves_the_login_parked() {
    let (old, _) = pair();
    let open = begin(&old, MOVE).unwrap();
    let body = old.login_move_body(MOVE).unwrap().unwrap();
    assert_eq!(body.sign_in_id, old.sign_in_name());
    let cli = crate::usable::open_store_read_only(&old.file()).unwrap();
    fail_replacement_write(&old);
    for state in [
        None,
        Some(ReplacementState::Replaced),
        Some(ReplacementState::Kept),
    ] {
        match state {
            None => assert_eq!(old.meta(ID).unwrap().state, RecordState::Active),
            Some(ReplacementState::Replaced) => {
                run_fixture_sql(&old, "DROP TRIGGER reject_notice;");
                assert_eq!(
                    old.retry_replacement().unwrap(),
                    ReplacementOutcome::Applied
                );
            }
            Some(state) => replace(&old, state),
        }
        let expected = match state {
            None => None,
            Some(ReplacementState::Replaced) => Some(ReplacementLoginBlock::Held),
            Some(ReplacementState::Kept) => Some(ReplacementLoginBlock::Fenced),
        };
        assert_eq!(
            leaving_login_replacement_read_only(&cli, ID).unwrap(),
            expected
        );
        let writes = old.subscribe_writes();
        assert!(matches!(
            old.note_login_move_attempt(MOVE),
            Err(StoreOpError::NeedsReauth)
        ));
        assert_eq!(old.login_move_out(MOVE).unwrap(), Some(open.clone()));
        assert!(!writes.has_changed().unwrap());
    }
    assert!(old
        .cancel_unsent_login_move_audited(MOVE, "operator")
        .unwrap());
    assert!(!old.note_login_move_attempt(MOVE).unwrap());
    assert_eq!(old.meta(ID).unwrap().state, RecordState::NeedsReauth);
    assert_eq!(
        old.login_move_out(MOVE).unwrap().unwrap().state,
        LoginMoveState::Cancelled
    );
}

fn assert_take_blocked(new: &Vault, sender: &str, move_id: &str, body: &LoginMoveBody) {
    let copy = new.remote_record(ID).unwrap().unwrap();
    let writes = new.subscribe_writes();
    assert!(matches!(
        take(new, sender, move_id, body),
        Err(StoreOpError::NeedsReauth)
    ));
    assert_eq!(new.remote_record(ID).unwrap(), Some(copy));
    assert!(matches!(new.meta(ID), Err(StoreOpError::NotFound)));
    assert_eq!(new.incoming_login_move(sender, move_id).unwrap(), None);
    assert!(!writes.has_changed().unwrap());
}

#[test]
fn replacement_blocks_new_ready_and_take_but_replays_known_inbound_answers() {
    let (old, new) = pair();
    begin(&old, MOVE).unwrap();
    let body = old.login_move_body(MOVE).unwrap().unwrap();
    assert_eq!(
        new.cancel_incoming_login_move_audited(OLD, SECOND_MOVE)
            .unwrap(),
        IncomingLoginMove::Cancelled
    );
    fail_replacement_write(&new);
    for pending in [true, false] {
        if !pending {
            run_fixture_sql(&new, "DROP TRIGGER reject_notice;");
            assert_eq!(
                new.retry_replacement().unwrap(),
                ReplacementOutcome::Applied
            );
        }
        assert!(matches!(
            new.check_login_move_ready(OLD, PAIR, ID),
            Err(StoreOpError::NeedsReauth)
        ));
        assert_take_blocked(&new, OLD, MOVE, &body);
        assert_eq!(
            take(&new, OLD, SECOND_MOVE, &body).unwrap(),
            IncomingLoginMove::Cancelled
        );
    }
    replace(&new, ReplacementState::Kept);
    assert_eq!(
        take(&new, OLD, MOVE, &body).unwrap(),
        IncomingLoginMove::Taken
    );
    let next = ReplacementEvent::new(THIRD_MOVE.into(), 11, ReplacementState::Replaced).unwrap();
    assert_eq!(
        new.apply_replacement(Some(&next)).unwrap(),
        ReplacementOutcome::Applied
    );
    assert_eq!(
        take(&new, OLD, MOVE, &body).unwrap(),
        IncomingLoginMove::Taken
    );
    assert_eq!(new.meta(ID).unwrap().state, RecordState::NeedsReauth);
}

#[test]
fn replacement_after_delivery_fences_the_returning_identity_and_token_independently() {
    let (old, new) = pair();
    begin(&old, MOVE).unwrap();
    let original = old.login_move_body(MOVE).unwrap().unwrap();
    assert!(old.note_login_move_attempt(MOVE).unwrap());
    assert_eq!(
        take(&new, OLD, MOVE, &original).unwrap(),
        IncomingLoginMove::Taken
    );
    replace(&old, ReplacementState::Replaced);
    let sent = old.login_move_out(MOVE).unwrap().unwrap();
    assert!(sent.last_attempt_at_ms.is_some());
    assert!(matches!(
        old.note_login_move_attempt(MOVE),
        Err(StoreOpError::NeedsReauth)
    ));
    assert_eq!(old.login_move_out(MOVE).unwrap(), Some(sent));

    // The pending answer may still finish a delivery admitted before replacement.
    assert!(old.finish_login_move_audited(MOVE, PAIR).unwrap());
    assert_eq!(
        old.login_move_out(MOVE).unwrap().unwrap().state,
        LoginMoveState::Moved
    );
    assert!(!old.note_login_move_attempt(MOVE).unwrap());
    replace(&old, ReplacementState::Kept);
    new.renew("renewed-away");
    old.check_login_move_ready(NEW, PAIR, ID).unwrap();
    begin_to(&new, SECOND_MOVE, OLD).unwrap();
    let mut renewed = new.login_move_body(SECOND_MOVE).unwrap().unwrap();
    assert_eq!(renewed.sign_in_id, original.sign_in_id);
    assert_eq!(
        renewed
            .record
            .oauth
            .as_ref()
            .unwrap()
            .refresh_token
            .expose(),
        "renewed-away"
    );
    assert_take_blocked(&old, NEW, SECOND_MOVE, &renewed);

    renewed.sign_in_id = THIRD_MOVE.into();
    let new_token = std::mem::replace(&mut renewed.record, original.record);
    assert_take_blocked(&old, NEW, SECOND_MOVE, &renewed);

    renewed.record = new_token;
    assert_eq!(
        take(&old, NEW, SECOND_MOVE, &renewed).unwrap(),
        IncomingLoginMove::Taken
    );
    assert_eq!(old.sign_in_name(), renewed.sign_in_id);
    assert_eq!(old.refresh_token(), "renewed-away");
}

#[test]
fn replacement_unclassified_refuses_new_handoffs_until_a_read_classifies_the_notice() {
    const SIDE_ID: &str = "oauth:side";
    for transition in [false, true] {
        let (mut old, mut new) = pair();
        replace(&old, ReplacementState::Kept);
        replace(&new, ReplacementState::Kept);
        old.sign_in("different");
        old.create(SIDE_ID, &login("side")).unwrap();
        let side = |move_id| NewLoginMove {
            move_id,
            credential_id: SIDE_ID,
            to: NEW,
            drop_handles: false,
        };
        old.begin_login_move_audited(&side(SECOND_MOVE), "operator")
            .unwrap();
        let open = begin(&old, MOVE).unwrap();
        let body = old.login_move_body(MOVE).unwrap().unwrap();
        let copy = new.remote_record(ID).unwrap();
        new.cancel_incoming_login_move_audited(OLD, SECOND_MOVE)
            .unwrap();

        let event = if transition {
            ReplacementEvent::new(THIRD_MOVE.into(), 11, ReplacementState::Replaced).unwrap()
        } else {
            replacement_notice(ReplacementState::Kept, 10)
        };
        for vault in [&mut old, &mut new] {
            vault.restart();
            run_fixture_sql(
                vault,
                "ALTER TABLE replacement_ledger RENAME TO inaccessible_ledger;",
            );
            assert!(matches!(
                vault.apply_replacement(Some(&event)),
                Err(StoreOpError::Store(message)) if message.contains("replacement_ledger")
            ));
            assert!(!vault.replacement_pending());
        }

        assert!(matches!(
            old.note_login_move_attempt(MOVE),
            Err(StoreOpError::Store(_))
        ));
        assert_eq!(old.login_move_out(MOVE).unwrap(), Some(open.clone()));
        assert!(old
            .cancel_unsent_login_move_audited(SECOND_MOVE, "operator")
            .unwrap());
        assert!(matches!(
            old.begin_login_move_audited(&side(THIRD_MOVE), "operator"),
            Err(StoreOpError::Store(_))
        ));
        assert!(old.login_move_out(THIRD_MOVE).unwrap().is_none());
        assert!(matches!(
            new.check_login_move_ready(OLD, PAIR, ID),
            Err(StoreOpError::Store(_))
        ));
        assert!(matches!(
            take(&new, OLD, MOVE, &body),
            Err(StoreOpError::Store(_))
        ));
        assert_eq!(new.incoming_login_move(OLD, MOVE).unwrap(), None);
        assert_eq!(new.remote_record(ID).unwrap(), copy);
        assert_eq!(
            take(&new, OLD, SECOND_MOVE, &body).unwrap(),
            IncomingLoginMove::Cancelled
        );
        assert_eq!(
            new.cancel_incoming_login_move_audited(OLD, THIRD_MOVE)
                .unwrap(),
            IncomingLoginMove::Cancelled
        );

        for vault in [&old, &new] {
            run_fixture_sql(
                vault,
                "ALTER TABLE inaccessible_ledger RENAME TO replacement_ledger;",
            );
        }
        if transition {
            assert!(matches!(
                old.note_login_move_attempt(MOVE),
                Err(StoreOpError::NeedsReauth)
            ));
            assert!(matches!(
                new.check_login_move_ready(OLD, PAIR, ID),
                Err(StoreOpError::NeedsReauth)
            ));
            assert_eq!(old.meta(ID).unwrap().state, RecordState::Active);
            assert_eq!(
                old.retry_replacement().unwrap(),
                ReplacementOutcome::Applied
            );
            assert_eq!(
                new.retry_replacement().unwrap(),
                ReplacementOutcome::Applied
            );
            assert_eq!(old.meta(ID).unwrap().state, RecordState::NeedsReauth);
            assert_eq!(old.login_move_out(MOVE).unwrap(), Some(open));
            assert_take_blocked(&new, OLD, MOVE, &body);
        } else {
            assert!(old.note_login_move_attempt(MOVE).unwrap());
            new.check_login_move_ready(OLD, PAIR, ID).unwrap();
            assert_eq!(
                take(&new, OLD, MOVE, &body).unwrap(),
                IncomingLoginMove::Taken
            );
            assert_eq!(
                old.retry_replacement().unwrap(),
                ReplacementOutcome::Ignored
            );
            assert_eq!(
                new.retry_replacement().unwrap(),
                ReplacementOutcome::Ignored
            );
        }
    }
}

/// One transaction of either side. A delivery carries what the old home would seal; a
/// late one carries what it sealed at its attempt.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Step {
    Begin,
    Attempt,
    Take,
    Finish,
    CancelUnsent,
    CancelAtNew,
    EndCancelled,
    SignInAgain,
}

/// Whether the old home's own transactions admit the answer of the new one here. The
/// caller of `Finish` and `EndCancelled` has the answer in hand, so the table lists them
/// only after the step that gives it.
#[test]
fn at_most_one_vault_may_renew_the_login_after_every_cut() {
    use Step::*;
    // Both vaults restart after every single step, so each step is a cut: the next one is
    // what a repeat or a later answer finds. The last column names who renews in the end.
    let table: &[(&str, &[Step], &str)] = &[
        ("nothing lost", &[Begin, Attempt, Take, Finish], "new"),
        (
            "cut before the first delivery",
            &[Begin, Begin, Attempt, Take, Finish],
            "new",
        ),
        (
            "delivery lost",
            &[Begin, Attempt, Attempt, Take, Finish],
            "new",
        ),
        (
            "answer lost",
            &[Begin, Attempt, Take, Attempt, Take, Finish],
            "new",
        ),
        (
            "answer twice",
            &[Begin, Attempt, Take, Take, Finish, Finish],
            "new",
        ),
        ("cancelled unsent", &[Begin, CancelUnsent], "old"),
        (
            "cancel comes too late to be local",
            &[Begin, Attempt, CancelUnsent],
            "nobody",
        ),
        (
            "cancelled after a lost delivery",
            &[Begin, Attempt, CancelAtNew, EndCancelled],
            "old",
        ),
        (
            "cancel answer lost",
            &[Begin, Attempt, CancelAtNew, CancelAtNew, EndCancelled],
            "old",
        ),
        (
            "late delivery after the cancel",
            &[Begin, Attempt, CancelAtNew, EndCancelled, Take],
            "old",
        ),
        (
            "late delivery before the cancel answer",
            &[Begin, Attempt, CancelAtNew, Take, EndCancelled],
            "old",
        ),
        (
            "cancel against a taken login",
            &[Begin, Attempt, Take, CancelAtNew, Finish],
            "new",
        ),
        (
            "sign-in after a lost delivery",
            &[Begin, Attempt, SignInAgain],
            "old",
        ),
        (
            "sign-in, then the late delivery",
            &[Begin, Attempt, SignInAgain, Take],
            "both, two logins",
        ),
        (
            "sign-in after a lost answer",
            &[Begin, Attempt, Take, SignInAgain, Finish],
            "both, two logins",
        ),
    ];
    for (name, steps, end) in table {
        let (mut old, mut new) = pair();
        let first = old.may_renew().expect("the login starts on the old home");
        assert_eq!(new.may_renew(), None, "{name}: a copy can't be renewed");
        let mut sealed: Option<LoginMoveBody> = None;
        let mut taken = false;
        for (index, step) in steps.iter().enumerate() {
            let at = format!("{name}, step {} {step:?}", index + 1);
            match step {
                Begin => {
                    begin(&old, MOVE).unwrap();
                }
                Attempt => {
                    assert!(old.note_login_move_attempt(MOVE).unwrap(), "{at}");
                    sealed = old.login_move_body(MOVE).unwrap();
                }
                Take => {
                    let answer = take(&new, OLD, MOVE, sealed.as_ref().unwrap()).unwrap();
                    taken |= answer == IncomingLoginMove::Taken;
                }
                Finish => {
                    old.finish_login_move_audited(MOVE, PAIR).unwrap();
                }
                CancelUnsent => {
                    let unsent = sealed.is_none();
                    assert_eq!(
                        old.cancel_unsent_login_move_audited(MOVE, "operator")
                            .unwrap(),
                        unsent,
                        "{at}"
                    );
                }
                CancelAtNew => {
                    let answer = new.cancel_incoming_login_move_audited(OLD, MOVE).unwrap();
                    assert_eq!(answer == IncomingLoginMove::Taken, taken, "{at}");
                }
                EndCancelled => {
                    assert!(old
                        .end_cancelled_login_move_audited(MOVE, "operator")
                        .unwrap());
                }
                SignInAgain => {
                    old.overwrite_unconditional_audited(
                        ID,
                        &login("second"),
                        AuditCtx::admin(AuditOp::Login),
                    )
                    .unwrap();
                }
            }
            for restarted in [false, true] {
                if restarted {
                    old.restart();
                    new.restart();
                }
                let both = [old.may_renew(), new.may_renew()];
                let holders = both.iter().flatten().filter(|hash| **hash == first).count();
                assert!(holders <= 1, "{at}: both vaults may renew the same login");
                if taken {
                    assert_ne!(
                        both[0].as_ref(),
                        Some(&first),
                        "{at}: taken, but renewed here"
                    );
                }
            }
        }
        let both = (old.may_renew(), new.may_renew());
        let found = match &both {
            (Some(_), None) => "old",
            (None, Some(_)) => "new",
            (None, None) => "nobody",
            (Some(left), Some(right)) => {
                assert_ne!(left, right, "{name}");
                "both, two logins"
            }
        };
        assert_eq!(found, *end, "{name}");
    }
}

#[test]
fn a_moved_login_is_whole_at_the_new_home_and_a_copy_at_the_old_one() {
    let (old, new) = pair();
    old.set_plan_since_audited(
        ID,
        Some("max_5x"),
        Some(7),
        AuditCtx::vault(AuditOp::SetPlan),
    )
    .unwrap();
    let before = new.remote_record(ID).unwrap().unwrap();
    begin(&old, MOVE).unwrap();
    let body = old.login_move_body(MOVE).unwrap().unwrap();
    take(&new, OLD, MOVE, &body).unwrap();
    let taken = new.get(ID).unwrap();
    assert_eq!(taken.record_version, 2);
    assert_eq!(taken.oauth.unwrap().refresh_token.expose(), "first");
    let meta = new.meta(ID).unwrap();
    assert_eq!(meta.categories, ["llm-provider"]);
    assert_eq!(meta.provider_ids, ["stub"]);
    assert_eq!(meta.plan_tier.as_deref(), Some("max_5x"));
    assert_eq!(meta.plan_tier_since_ms, Some(7));
    assert_ne!(meta.incarnation, Some(before.incarnation));
    assert!(new.remote_record(ID).unwrap().is_none());

    assert!(old.finish_login_move_audited(MOVE, PAIR).unwrap());
    assert!(matches!(old.get(ID), Err(StoreOpError::NotFound)));
    let copy = old.remote_record(ID).unwrap().unwrap();
    assert_eq!(copy.home_member, NEW);
    assert_eq!(copy.source, RemoteRecordSource::HomeWatch);
    assert_eq!(copy.home_pairing_id.as_deref(), Some(PAIR));
    assert_eq!(copy.last_home_version, 2);
    let inventory = old.remote_inventory().unwrap();
    assert_eq!(inventory[0].categories, ["llm-provider"]);
    assert_eq!(inventory[0].provider_ids, ["stub"]);
    assert_eq!(inventory[0].plan_tier.as_deref(), Some("max_5x"));
    assert!(old.login_moved_away(ID).unwrap());
    assert_eq!(old.ops(), ["login_move_out", "login_moved"]);
    assert_eq!(new.ops(), ["login_move_in"]);
    old.verify_audit_chain().unwrap();
    new.verify_audit_chain().unwrap();
}

/// A lost delivery reply can leave the old computer showing a login that has already
/// moved. An edit from that page must not report success on the wrong computer.
#[test]
fn plan_and_problem_edits_wait_until_the_login_move_ends() {
    let mut record = login("first");
    record.refresh_adapter = Some("antigravity".into());
    let (old, new) = pair_with(&record);
    let meta = old.meta(ID).unwrap();
    let incarnation = meta.incarnation.unwrap();
    assert!(old
        .report_condition_in_incarnation(
            ID,
            meta.record_version,
            &incarnation,
            ConditionReport {
                reason: "provider_ineligible",
                provider_status: 403,
                action_url: None,
            },
            AuditCtx::vault(AuditOp::ReportCondition),
            AuthEventPrincipal::Enrolled("reader-fixture"),
        )
        .unwrap());
    let set = |tier| old.set_plan_audited(ID, Some(tier), AuditCtx::admin(AuditOp::SetPlan));
    let clear = || old.clear_condition_audited(ID, AuditCtx::admin(AuditOp::ClearCondition));
    let assert_paused = || {
        let audit = old.read_audit(None).unwrap();
        assert!(matches!(set("max_5x"), Err(StoreOpError::CredentialMoving)));
        assert!(matches!(
            old.set_plan_audited(ID, None, AuditCtx::admin(AuditOp::SetPlan)),
            Err(StoreOpError::CredentialMoving)
        ));
        assert!(matches!(clear(), Err(StoreOpError::CredentialMoving)));
        assert!(old
            .credential_condition(ID, &incarnation)
            .unwrap()
            .is_some());
        assert_eq!(old.read_audit(None).unwrap(), audit);
    };
    set("max").unwrap();
    begin(&old, MOVE).unwrap();
    assert_paused();
    let body = old.login_move_body(MOVE).unwrap().unwrap();
    assert!(old.note_login_move_attempt(MOVE).unwrap());
    assert_eq!(
        take(&new, OLD, MOVE, &body).unwrap(),
        IncomingLoginMove::Taken
    );
    assert_eq!(new.meta(ID).unwrap().plan_tier.as_deref(), Some("max"));
    assert!(old.open_login_move_of(ID).unwrap().is_some());
    assert_paused();
    let retry = old.login_move_body(MOVE).unwrap().unwrap();
    assert_eq!(retry.plan.as_ref().unwrap().tier, "max");
    assert_eq!(
        take(&new, OLD, MOVE, &retry).unwrap(),
        IncomingLoginMove::Taken
    );
    assert!(old.finish_login_move_audited(MOVE, PAIR).unwrap());
    assert_eq!(
        old.remote_inventory().unwrap()[0].plan_tier.as_deref(),
        Some("max")
    );
    assert_eq!(
        new.set_plan_audited(ID, Some("max_5x"), AuditCtx::admin(AuditOp::SetPlan))
            .unwrap()
            .as_deref(),
        Some("max_5x")
    );
    assert!(matches!(clear(), Err(StoreOpError::ConditionHomeOwned)));
}

#[test]
fn cancelling_a_move_allows_plan_and_problem_edits_again() {
    let (old, _new) = pair();
    begin(&old, MOVE).unwrap();
    assert!(old
        .cancel_unsent_login_move_audited(MOVE, "operator")
        .unwrap());
    assert_eq!(
        old.set_plan_audited(ID, Some("max"), AuditCtx::admin(AuditOp::SetPlan))
            .unwrap()
            .as_deref(),
        Some("max")
    );
    assert!(!old
        .clear_condition_audited(ID, AuditCtx::admin(AuditOp::ClearCondition))
        .unwrap());
}

/// The provider refused the token to a program on the new home, and the old home never heard
/// of it. The new home may renew now, so it must not serve that token once more.
#[test]
fn a_report_that_never_left_the_new_home_goes_along_with_the_login() {
    // The login is renewed once before it leaves, so version 1 is an earlier token.
    for (reported, refused) in [(None, false), (Some(1), false), (Some(2), true)] {
        let (old, new) = pair();
        old.renew("second");
        if let Some(version) = reported {
            let copy = new.remote_record(ID).unwrap().unwrap();
            new.remote_record_raise_reported_version(ID, &copy.incarnation, version)
                .unwrap();
        }
        begin(&old, MOVE).unwrap();
        let body = old.login_move_body(MOVE).unwrap().unwrap();
        assert_eq!((body.version, body.token_refused), (2, false));
        take(&new, OLD, MOVE, &body).unwrap();
        assert_eq!(new.meta(ID).unwrap().stale_pending, refused, "{reported:?}");
    }
}

/// The renewal adapter's name, which health and the lists read, is stored in the vault that
/// has the login and goes when that vault keeps only a copy. The login moves to the new home
/// here and then back.
#[test]
fn whose_login_it_is_follows_the_login_there_and_back() {
    let (old, new) = pair();
    let noted = |vault: &Vault| {
        let rows = vault.list_meta().unwrap();
        let row = rows.into_iter().find(|(id, _)| id == ID);
        row.map(|(_, meta)| meta.refresh_adapter)
    };
    let here = Some(Some("stub".to_owned()));
    let total = |vault: &Vault| vault.health_snapshot_at(now_ms()).credentials_total;
    begin(&old, MOVE).unwrap();
    assert_eq!((noted(&old), noted(&new)), (here.clone(), None));
    let while_leaving = old.health_snapshot_at(now_ms());
    assert_eq!((while_leaving.active, while_leaving.needs_reauth), (1, 0));
    let body = old.login_move_body(MOVE).unwrap().unwrap();
    take(&new, OLD, MOVE, &body).unwrap();
    old.finish_login_move_audited(MOVE, PAIR).unwrap();
    assert_eq!((noted(&old), noted(&new)), (None, here.clone()));
    assert_eq!((total(&old), total(&new)), (0, 1));
    go(&new, NEW, &old, OLD, SECOND_MOVE);
    assert_eq!((noted(&old), noted(&new)), (here, None));
    assert_eq!((total(&old), total(&new)), (1, 0));
}

#[test]
fn a_repeated_delivery_stores_nothing_whatever_its_bytes() {
    let (old, new) = pair();
    begin(&old, MOVE).unwrap();
    let mut body = old.login_move_body(MOVE).unwrap().unwrap();
    take(&new, OLD, MOVE, &body).unwrap();
    let hash = refresh_token_hash("first");
    let version = new.meta(ID).unwrap().record_version;
    // The new home has renewed since. A repeat must not bring the used token back.
    new.open_intent(ID, version, &hash).unwrap();
    let incarnation = new.meta(ID).unwrap().incarnation.unwrap();
    new.commit_refresh(ID, version, &incarnation, &login("renewed"), None)
        .unwrap();
    let audit = new.read_audit(None).unwrap();
    body.past_homes.clear();
    for _ in 0..10 {
        assert_eq!(
            take(&new, OLD, MOVE, &body).unwrap(),
            IncomingLoginMove::Taken
        );
    }
    assert_eq!(new.read_audit(None).unwrap(), audit);
    assert_eq!(
        new.get(ID).unwrap().oauth.unwrap().refresh_token.expose(),
        "renewed"
    );
}

#[test]
fn the_new_home_takes_only_its_own_copy_of_the_senders_login() {
    let (old, new) = pair();
    begin(&old, MOVE).unwrap();
    let body = old.login_move_body(MOVE).unwrap().unwrap();
    let refusal = |error: StoreOpError| error.wire_code().unwrap().to_owned();
    // Another computer, or this one after a new pairing.
    new.share_with(THIRD);
    assert_eq!(
        refusal(take(&new, THIRD, MOVE, &body).unwrap_err()),
        "login_move_no_copy"
    );
    assert_eq!(
        refusal(
            new.check_login_move_ready(OLD, "pairing-2", ID)
                .unwrap_err()
        ),
        "login_move_no_copy"
    );
    // The switch towards the old home is off now, so it would lose the login.
    assert_eq!(
        refusal(new.check_login_move_ready(OLD, PAIR, ID).unwrap_err()),
        "login_move_sharing_off"
    );
    assert_eq!(
        refusal(take(&new, OLD, MOVE, &body).unwrap_err()),
        "login_move_sharing_off"
    );
    new.share_with(OLD);
    new.check_login_move_ready(OLD, PAIR, ID).unwrap();
    // A copy that the person added by hand isn't the automatic one.
    new.remote_convert_home_watch_audited(ID, OLD).unwrap();
    assert_eq!(
        refusal(take(&new, OLD, MOVE, &body).unwrap_err()),
        "login_move_no_copy"
    );
    assert!(matches!(new.get(ID), Err(StoreOpError::NotFound)));

    let holder = Vault::new(43, NEW);
    holder.share_with(OLD);
    holder.create(ID, &login("its-own")).unwrap();
    assert_eq!(
        refusal(take(&holder, OLD, MOVE, &body).unwrap_err()),
        "credential_id_is_local"
    );
    assert_eq!(
        holder
            .get(ID)
            .unwrap()
            .oauth
            .unwrap()
            .refresh_token
            .expose(),
        "its-own"
    );
}

#[test]
fn a_body_the_vault_cannot_trust_is_not_taken() {
    let (old, new) = pair();
    begin(&old, MOVE).unwrap();
    let good = || old.login_move_body(MOVE).unwrap().unwrap();
    type Break = fn(&mut LoginMoveBody);
    let breaks: [(&str, Break); 7] = [
        ("the name of the sign-in", |body| {
            body.sign_in_id = "work".into()
        }),
        ("version of the body", |body| body.v = 2),
        ("a key", |body| {
            body.record = VaultRecord::new_static(CredentialKind::ApiKey, "x", b"k".to_vec(), None)
        }),
        ("a GitHub App", |body| {
            body.record.refresh_adapter = Some("github_app".into())
        }),
        ("a category", |body| {
            body.categories.push("No Category".into())
        }),
        ("an earlier home", |body| {
            body.past_homes[0].member = "me".into()
        }),
        ("one earlier home too many", |body| {
            let home = body.past_homes[0].clone();
            body.past_homes = vec![home; MAX_PAST_HOMES + 1];
        }),
    ];
    for (name, damage) in breaks {
        let mut body = good();
        damage(&mut body);
        let error = take(&new, OLD, MOVE, &body).unwrap_err();
        assert_eq!(error.wire_code(), Some("login_move_body_invalid"), "{name}");
        assert!(new.remote_record(ID).unwrap().is_some(), "{name}");
    }
    let mut body = good();
    body.past_homes = vec![body.past_homes[0].clone(); MAX_PAST_HOMES];
    assert_eq!(
        take(&new, OLD, MOVE, &body).unwrap(),
        IncomingLoginMove::Taken
    );
}

#[test]
fn a_login_leaves_only_when_its_renewal_token_is_known_and_no_program_loses_it() {
    let (old, _new) = pair();
    let code = |error: StoreOpError| error.wire_code().map(str::to_owned);
    // A renewal that ended without a stored result.
    old.open_intent(ID, 1, &refresh_token_hash("first"))
        .unwrap();
    assert!(matches!(begin(&old, MOVE), Err(StoreOpError::NeedsReauth)));
    old.clear_intent(ID).unwrap();
    old.invalidate(ID).unwrap();
    assert!(matches!(begin(&old, MOVE), Err(StoreOpError::NeedsReauth)));
    old.reactivate_audited(ID, AuditCtx::vault(AuditOp::Reactivate))
        .unwrap();

    let handle = mint_handle().unwrap();
    old.put_handle_hash(&handle.hash, ID, AuditCtx::admin(AuditOp::MintHandle))
        .unwrap();
    let error = begin(&old, MOVE).unwrap_err();
    assert!(error.to_string().contains("1 program handle"));
    assert_eq!(code(error).as_deref(), Some("login_move_handles_exist"));
    assert!(old.may_renew().is_some());
    old.begin_login_move_audited(
        &NewLoginMove {
            move_id: MOVE,
            credential_id: ID,
            to: NEW,
            drop_handles: true,
        },
        "operator",
    )
    .unwrap();

    let key = VaultRecord::new_static(CredentialKind::ApiKey, "x", b"k".to_vec(), None);
    old.create("apikey:x", &key).unwrap();
    let error = old
        .begin_login_move_audited(
            &NewLoginMove {
                move_id: SECOND_MOVE,
                credential_id: "apikey:x",
                to: NEW,
                drop_handles: true,
            },
            "operator",
        )
        .unwrap_err();
    assert_eq!(code(error).as_deref(), Some("login_not_movable"));
}

#[test]
fn a_leaving_login_has_one_way_at_a_time() {
    let (old, _new) = pair();
    let first = begin(&old, MOVE).unwrap();
    assert_eq!(
        begin(&old, SECOND_MOVE).unwrap(),
        first,
        "the same way goes on"
    );
    assert!(matches!(
        begin_to(&old, SECOND_MOVE, THIRD),
        Err(StoreOpError::CredentialMoving)
    ));
    assert_eq!(old.open_login_moves().unwrap(), [first]);
}

#[test]
fn every_other_change_of_a_leaving_login_is_refused() {
    type Change = fn(&EncryptedStore) -> Result<(), StoreOpError>;
    let changes: [(&str, Change); 9] = [
        ("import --replace", |store| {
            store.overwrite_unconditional_audited(
                ID,
                &login("other"),
                AuditCtx::admin(AuditOp::Import),
            )
        }),
        ("replace after a comparison", |store| {
            let hash = payload_hash(store.get(ID).unwrap().payload.expose());
            store.overwrite_cas_audited(
                ID,
                &login("other"),
                &hash,
                AuditCtx::admin(AuditOp::Overwrite),
            )
        }),
        ("logout", |store| {
            store
                .retire_and_revoke_all_audited(ID, AuditCtx::admin(AuditOp::Invalidate))
                .map(|_| ())
        }),
        ("invalidate", |store| {
            store
                .invalidate_and_revoke_all_audited(ID, AuditCtx::admin(AuditOp::Invalidate))
                .map(|_| ())
        }),
        ("reactivate", |store| {
            store
                .reactivate_audited(ID, AuditCtx::admin(AuditOp::Reactivate))
                .map(|_| ())
        }),
        ("remove", |store| {
            store
                .remove_audited(ID, AuditCtx::admin(AuditOp::Remove))
                .map(|_| ())
        }),
        ("set-identity", |store| {
            store.set_identity_audited(
                ID,
                RecordIdentity {
                    account_id: Some("someone".into()),
                    ..RecordIdentity::default()
                },
                AuditCtx::admin(AuditOp::SetIdentity),
            )
        }),
        ("mint-handle", |store| {
            let handle = mint_handle().unwrap();
            store.put_handle_hash(&handle.hash, ID, AuditCtx::admin(AuditOp::MintHandle))
        }),
        ("a renewal", |store| {
            store.open_intent(ID, 1, &refresh_token_hash("first"))
        }),
    ];
    for (name, change) in changes {
        let (old, _new) = pair();
        begin(&old, MOVE).unwrap();
        let audit = old.read_audit(None).unwrap();
        let error = change(&old).expect_err(name);
        assert!(
            matches!(error, StoreOpError::CredentialMoving),
            "{name}: {error}"
        );
        assert_eq!(error.wire_class(), Some("transient"), "{name}");
        assert_eq!(old.read_audit(None).unwrap(), audit, "{name}");
        old.cancel_unsent_login_move_audited(MOVE, "operator")
            .unwrap();
        change(&old).unwrap_or_else(|error| panic!("{name} after the cancel: {error}"));
    }
}

/// A sign-in with another account can be turned down after the transaction began. The old
/// login is still stored then, so it must stay unrenewed.
#[test]
fn a_sign_in_that_is_turned_down_does_not_end_the_move() {
    let (old, _new) = pair();
    let mut saved = login("first");
    saved.identity.account_id = Some("one".into());
    old.overwrite_unconditional_audited(ID, &saved, AuditCtx::admin(AuditOp::Import))
        .unwrap();
    begin(&old, MOVE).unwrap();
    let mut other = login("second");
    other.identity.account_id = Some("two".into());
    let error = old
        .overwrite_unconditional_audited(ID, &other, AuditCtx::admin(AuditOp::Login))
        .unwrap_err();
    assert!(matches!(error, StoreOpError::AccountChanged(_)));
    assert_eq!(
        old.login_move_out(MOVE).unwrap().unwrap().state,
        LoginMoveState::Leaving
    );
    assert_eq!(old.may_renew(), None);
}

/// The trigger alone keeps a leaving login unrenewed, also when an intent row is changed
/// in place.
#[test]
fn the_store_itself_refuses_a_renewal_intent_of_a_leaving_login() {
    let (old, _new) = pair();
    begin(&old, MOVE).unwrap();
    for statement in [
        "INSERT INTO refresh_intent VALUES ('oauth:work', 1, 'hash', 1, 1)",
        "INSERT OR REPLACE INTO refresh_intent VALUES ('oauth:work', 1, 'hash', 1, 1)",
    ] {
        let error = old
            .with_raw_conn(|conn| conn.execute_batch(statement))
            .unwrap_err();
        assert!(
            matches!(error, StoreOpError::CredentialMoving),
            "{statement}"
        );
    }
    old.with_raw_conn(|conn| {
        conn.execute_batch("INSERT INTO refresh_intent VALUES ('oauth:other', 1, 'hash', 1, 1)")
    })
    .unwrap();
    let error = old
        .with_raw_conn(|conn| {
            conn.execute_batch("UPDATE refresh_intent SET credential_id = 'oauth:work'")
        })
        .unwrap_err();
    assert!(matches!(error, StoreOpError::CredentialMoving));
}

// ---- a copy of an old store -------------------------------------------------------------

/// Apply `home`'s list to `store`, naming the moves away from this very vault.
fn apply_list(store: &EncryptedStore, home: &str, version: u64, moved: Option<MovedFromHere>) {
    apply_list_after(store, home, version, moved, &[]);
}

/// The same, naming the other vaults that held the login before.
fn apply_list_after(
    store: &EncryptedStore,
    home: &str,
    version: u64,
    moved: Option<MovedFromHere>,
    earlier: &[&str],
) {
    let earlier: BTreeMap<String, Vec<String>> = BTreeMap::from([(
        ID.into(),
        earlier.iter().map(|home| (*home).to_owned()).collect(),
    )]);
    if store.meta(VAULT_TRANSFER_ID).is_err() {
        store
            .create(
                VAULT_TRANSFER_ID,
                &VaultRecord::new_static(
                    CredentialKind::KemKey,
                    "vault",
                    crate::kem::generate_key().unwrap().into_bytes(),
                    None,
                ),
            )
            .unwrap();
    }
    let key = store.meta(VAULT_TRANSFER_ID).unwrap();
    let own = store.federation_self_member().unwrap().unwrap();
    let generation = store
        .hub_login_home_state(home)
        .unwrap()
        .map_or(HubGeneration::FIRST, |state| {
            state.generation.checked_next().unwrap()
        });
    let moved: BTreeMap<String, MovedFromHere> =
        moved.into_iter().map(|moved| (ID.into(), moved)).collect();
    store
        .apply_hub_login_audited(
            &HubLoginApply {
                home_member: home,
                recipient_member: &own,
                pairing_id: PAIR,
                generation,
                recipient_key_incarnation: key.incarnation.as_deref().unwrap(),
                recipient_key_record_version: key.record_version,
                moved_from_here: &moved,
                earlier_homes: &earlier,
            },
            HubLoginApplyMode::NewSnapshot {
                rows: &[row(version)],
                retained_ids: &[],
            },
            || true,
        )
        .unwrap()
        .expect("the list is applied");
}

/// What `home` lists about the login for the vault of `member`.
fn listed_for(home: &EncryptedStore, member: &str) -> Option<MovedFromHere> {
    let logins = home.past_homes_of_logins().unwrap();
    let past = logins.get(ID)?;
    let entry = past.homes.iter().find(|past| past.member == member)?;
    Some(MovedFromHere {
        move_id: entry.move_id.clone(),
        sign_in_id: past.sign_in_id.clone(),
    })
}

fn home_of(store: &EncryptedStore) -> Option<String> {
    store
        .remote_record(ID)
        .unwrap()
        .map(|record| record.home_member)
}

/// Move the login from `from` to `to`, with every answer in time.
fn go(from: &Vault, from_member: &str, to: &Vault, to_member: &str, move_id: &str) {
    begin_to(from, move_id, to_member).unwrap();
    from.note_login_move_attempt(move_id).unwrap();
    let body = from.login_move_body(move_id).unwrap().unwrap();
    assert_eq!(
        take(to, from_member, move_id, &body).unwrap(),
        IncomingLoginMove::Taken
    );
    from.finish_login_move_audited(move_id, PAIR).unwrap();
}

/// The old home's store is put back to a copy from before the move, or from between its
/// start and the first delivery. Whatever it does before it reads the new home's list, it
/// ends up without the login, unless the person signed in to it anew.
#[test]
fn a_store_that_was_put_back_gives_up_the_sign_in_that_moved_however_often_it_renewed_it() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Then {
        Cancel,
        Renew,
        SignIn,
    }
    use Then::*;
    let cases: &[(bool, &[Then], bool)] = &[
        // Copied before the move, so there is no row of it.
        (false, &[], false),
        (false, &[Renew], false),
        (false, &[Renew, Renew, Renew, Renew], false),
        (false, &[SignIn], true),
        (false, &[Renew, SignIn], true),
        (false, &[SignIn, Renew], true),
        // Copied while leaving and never sent, so a cancel asks nobody.
        (true, &[], false),
        (true, &[Cancel], false),
        (true, &[Cancel, Renew], false),
        (true, &[Cancel, Renew, Renew, Renew, Renew], false),
        (true, &[Cancel, SignIn], true),
        (true, &[Cancel, Renew, SignIn], true),
        (true, &[Cancel, SignIn, Renew], true),
        (true, &[SignIn], true),
    ];
    for (leaving, then, kept) in cases {
        let at = format!("copied while leaving: {leaving}, then {then:?}");
        let (mut old, new) = pair();
        if !leaving {
            old.back_up();
        }
        begin(&old, MOVE).unwrap();
        if *leaving {
            old.back_up();
        }
        go(&old, OLD, &new, NEW, MOVE);
        // The new home has renewed too, so its version is ahead of a single renewal here.
        new.renew("new-1");
        new.renew("new-2");
        old.put_back();
        for (index, step) in then.iter().enumerate() {
            match step {
                Cancel => assert!(old
                    .cancel_unsent_login_move_audited(MOVE, "operator")
                    .unwrap()),
                Renew => old.renew(&format!("old-{index}")),
                SignIn => old.sign_in("another-grant"),
            }
        }
        apply_list(&old, NEW, 4, listed_for(&new, OLD));
        assert_eq!(old.may_renew().is_some(), *kept, "{at}");
        assert_eq!(home_of(&old).is_none(), *kept, "{at}");
        assert!(new.may_renew().is_some(), "{at}");
        old.restart();
        assert_eq!(old.may_renew().is_some(), *kept, "{at}, restarted");
    }
}

#[test]
fn a_list_that_names_no_move_leaves_the_own_login_alone() {
    let (old, _new) = pair();
    apply_list(&old, NEW, 5, None);
    assert!(old.may_renew().is_some());
    assert_eq!(home_of(&old), None);
}

#[test]
fn a_new_sign_in_after_the_move_is_kept_although_its_version_starts_again() {
    let (old, new) = pair();
    for renewal in 0..4 {
        old.renew(&format!("first-{renewal}"));
    }
    go(&old, OLD, &new, NEW, MOVE);
    old.set_login_sharing_audited(false, "operator").unwrap();
    old.create_audited(ID, &login("fresh"), AuditCtx::admin(AuditOp::Login))
        .unwrap();
    old.set_login_sharing_audited(true, "operator").unwrap();
    assert_eq!(old.meta(ID).unwrap().record_version, 1);
    apply_list(&old, NEW, 6, listed_for(&new, OLD));
    assert_eq!(old.refresh_token(), "fresh");
}

#[test]
fn the_list_completes_a_move_whose_answer_was_lost() {
    let (old, new) = pair();
    begin(&old, MOVE).unwrap();
    old.note_login_move_attempt(MOVE).unwrap();
    let body = old.login_move_body(MOVE).unwrap().unwrap();
    take(&new, OLD, MOVE, &body).unwrap();
    apply_list(&old, NEW, 2, listed_for(&new, OLD));
    assert_eq!(home_of(&old).as_deref(), Some(NEW));
    assert_eq!(
        old.login_move_out(MOVE).unwrap().unwrap().state,
        LoginMoveState::Moved
    );
    assert_eq!(old.ops(), ["login_move_out", "login_moved"]);
}

/// After the way back the other vault's last list still names the first move, and the
/// sign-in is the very same. Without the ended row the login would be lost on both sides.
#[test]
fn a_late_list_does_not_take_a_login_that_came_back() {
    let (old, new) = pair();
    let name = old.sign_in_name();
    go(&old, OLD, &new, NEW, MOVE);
    let late = listed_for(&new, OLD);
    assert_eq!(late.as_ref().unwrap().sign_in_id, name);
    go(&new, NEW, &old, OLD, SECOND_MOVE);
    assert_eq!(old.sign_in_name(), name);
    apply_list(&old, NEW, 9, late);
    assert!(old.may_renew().is_some());
    assert_eq!(home_of(&old), None);

    // And once more to the other side: a store from before this way gives the login up.
    let mut old = old;
    old.back_up();
    go(&old, OLD, &new, NEW, THIRD_MOVE);
    assert_eq!(new.sign_in_name(), name);
    old.put_back();
    old.renew("old");
    apply_list(&old, NEW, 10, listed_for(&new, OLD));
    assert_eq!(old.may_renew(), None);
    assert_eq!(home_of(&old).as_deref(), Some(NEW));
}

/// Old home, new home, third computer: the third one's list still tells the first.
#[test]
fn every_earlier_home_travels_with_the_login() {
    let (mut old, new) = pair();
    let third = Vault::new(44, THIRD);
    third.copy_from(NEW);
    third.share_with(NEW);
    old.back_up();
    let name = old.sign_in_name();
    go(&old, OLD, &new, NEW, MOVE);
    go(&new, NEW, &third, THIRD, SECOND_MOVE);
    let homes = third.past_homes_of_logins().unwrap();
    assert_eq!(homes[ID].sign_in_id, name);
    assert_eq!(
        homes[ID]
            .homes
            .iter()
            .map(|home| (home.member.as_str(), home.move_id.as_str()))
            .collect::<Vec<_>>(),
        [(OLD, MOVE), (NEW, SECOND_MOVE)]
    );
    old.put_back();
    old.renew("old");
    apply_list(&old, THIRD, 5, listed_for(&third, OLD));
    assert_eq!(old.may_renew(), None);
    assert_eq!(home_of(&old).as_deref(), Some(THIRD));

    // A renewal keeps the list. Another sign-in has no earlier homes.
    third.renew("third");
    assert_eq!(third.past_homes_of_logins().unwrap(), homes);
    third.sign_in("s");
    assert!(third.past_homes_of_logins().unwrap().is_empty());
}

/// A copy leaves an earlier home when the present one lists the login, and goes back with
/// it. A list from before the way back has a lower version and doesn't turn it round.
#[test]
fn a_copy_follows_the_present_home_and_not_a_late_list() {
    let third = Vault::new(44, THIRD);
    third.set_login_sharing_audited(true, "test").unwrap();
    third.copy_from(OLD);
    let home = || home_of(&third).unwrap();
    // Without the earlier home named, two vaults claim one id, and the first stays.
    apply_list(&third, NEW, 2, None);
    assert_eq!(home(), OLD);
    apply_list_after(&third, NEW, 2, None, &[OLD]);
    assert_eq!(home(), NEW);
    apply_list_after(&third, OLD, 3, None, &[NEW]);
    assert_eq!(home(), OLD);
    for late in [2, 3] {
        apply_list_after(&third, NEW, late, None, &[OLD]);
        assert_eq!(home(), OLD, "version {late}");
    }
    apply_list_after(&third, NEW, 4, None, &[OLD]);
    assert_eq!(home(), NEW);
}

/// Tokens that come from outside are another sign-in. Whatever else changes a login, it
/// stays the same one, or an old store could keep what it gave away.
#[test]
fn only_other_tokens_from_outside_give_a_sign_in_a_new_name() {
    type Change = fn(&mut Vault);
    let other: [(&str, Change); 5] = [
        ("a sign-in in the browser, by code or in the app", |vault| {
            vault.sign_in("other")
        }),
        ("an import", |vault| {
            vault
                .overwrite_unconditional_audited(
                    ID,
                    &login("other"),
                    AuditCtx::admin(AuditOp::Import),
                )
                .unwrap()
        }),
        ("a pasted login", |vault| {
            vault
                .overwrite_unconditional_audited(
                    ID,
                    &login("other"),
                    AuditCtx::admin(AuditOp::Overwrite),
                )
                .unwrap()
        }),
        ("a replacement after a comparison", |vault| {
            let hash = payload_hash(vault.get(ID).unwrap().payload.expose());
            vault
                .overwrite_cas_audited(
                    ID,
                    &login("other"),
                    &hash,
                    AuditCtx::admin(AuditOp::Overwrite),
                )
                .unwrap()
        }),
        ("removed and signed in again", |vault| {
            vault
                .remove_audited(ID, AuditCtx::admin(AuditOp::Remove))
                .unwrap();
            vault
                .create_audited(ID, &login("other"), AuditCtx::admin(AuditOp::Login))
                .unwrap()
        }),
    ];
    let same: [(&str, Change); 9] = [
        ("a renewal", |vault| vault.renew("renewed")),
        ("the same token stored again", |vault| {
            vault.sign_in("first")
        }),
        ("another master key", |vault| {
            vault
                .store
                .as_mut()
                .unwrap()
                .rotate_master_key(MasterKey::from_bytes([77; 32]))
                .unwrap();
        }),
        ("an identity", |vault| {
            vault
                .set_identity_audited(
                    ID,
                    RecordIdentity {
                        account_id: Some("someone".into()),
                        ..RecordIdentity::default()
                    },
                    AuditCtx::admin(AuditOp::SetIdentity),
                )
                .unwrap()
        }),
        ("a plan", |vault| {
            vault
                .set_plan_audited(ID, Some("max"), AuditCtx::admin(AuditOp::SetPlan))
                .unwrap();
        }),
        ("a category", |vault| {
            vault
                .set_categories_audited(
                    ID,
                    SetCategoryMode::Add,
                    &["connector".into()],
                    AuditCtx::admin(AuditOp::SetCategory),
                )
                .unwrap();
        }),
        ("a provider id", |vault| {
            vault
                .set_providers_audited(
                    ID,
                    SetProvidersMode::Set,
                    &["another".into()],
                    AuditCtx::admin(AuditOp::SetProviders),
                )
                .unwrap();
        }),
        ("logged out and back", |vault| {
            vault
                .invalidate_audited(ID, AuditCtx::admin(AuditOp::Invalidate))
                .unwrap();
            vault
                .reactivate_audited(ID, AuditCtx::admin(AuditOp::Reactivate))
                .unwrap();
        }),
        ("a move there and back", |vault| {
            let new = Vault::new(42, NEW);
            new.copy_from(OLD);
            new.share_with(OLD);
            go(vault, OLD, &new, NEW, MOVE);
            go(&new, NEW, vault, OLD, SECOND_MOVE);
        }),
    ];
    // From a row that was never replaced, and from one that already has a name.
    for named in [false, true] {
        for (changes, keeps) in [(&other[..], false), (&same[..], true)] {
            for (name, change) in changes {
                let (mut old, _new) = pair();
                if named {
                    old.sign_in("earlier");
                    old.sign_in("first");
                }
                let before = old.sign_in_name();
                change(&mut old);
                assert_eq!(
                    old.sign_in_name() == before,
                    keeps,
                    "{name}, named: {named}"
                );
            }
        }
    }
}

#[path = "store_credential_writer_inventory_tests.rs"]
mod writer_inventory;

/// The renewal token that is on its way can't come back into use by storing it again.
#[test]
fn a_leaving_login_is_not_replaced_by_itself() {
    let (old, _new) = pair();
    begin(&old, MOVE).unwrap();
    let error = old
        .overwrite_unconditional_audited(ID, &login("first"), AuditCtx::admin(AuditOp::Login))
        .unwrap_err();
    assert!(matches!(error, StoreOpError::CredentialMoving));
    assert_eq!(old.may_renew(), None);
    assert_eq!(old.meta(ID).unwrap().record_version, 1);
}

#[test]
fn a_login_comes_back_the_same_way() {
    let (old, new) = pair();
    begin(&old, MOVE).unwrap();
    take(
        &new,
        OLD,
        MOVE,
        &old.login_move_body(MOVE).unwrap().unwrap(),
    )
    .unwrap();
    old.finish_login_move_audited(MOVE, PAIR).unwrap();
    begin_to(&new, SECOND_MOVE, OLD).unwrap();
    let body = new.login_move_body(SECOND_MOVE).unwrap().unwrap();
    assert_eq!(
        take(&old, NEW, SECOND_MOVE, &body).unwrap(),
        IncomingLoginMove::Taken
    );
    new.finish_login_move_audited(SECOND_MOVE, PAIR).unwrap();
    assert!(old.may_renew().is_some());
    assert_eq!(new.may_renew(), None);
    assert_eq!(home_of(&new).as_deref(), Some(OLD));
    assert_eq!(old.get(ID).unwrap().record_version, 3);
    // The present home is no earlier home of its own login.
    assert_eq!(old.past_homes_of_logins().unwrap()[ID].homes.len(), 1);
}

/// With sharing off the old home takes no copies. The login must go all the same.
#[test]
fn the_old_home_never_keeps_a_login_that_the_new_one_has() {
    let (old, _new) = pair();
    begin(&old, MOVE).unwrap();
    old.set_login_sharing_audited(false, "operator").unwrap();
    old.finish_login_move_audited(MOVE, PAIR).unwrap();
    assert!(matches!(old.get(ID), Err(StoreOpError::NotFound)));
    assert_eq!(home_of(&old), None);
}

// ---- the engine -------------------------------------------------------------------------

fn moving(result: Result<impl Sized, EngineError>) -> bool {
    matches!(
        result,
        Err(EngineError::Store(StoreOpError::CredentialMoving))
    )
}

fn leaving_engine(
    record: &VaultRecord,
) -> (
    TestTempDir,
    RefreshEngine,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    let (root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 45);
    store
        .set_federation_self_member_audited(OLD, AuditCtx::vault(AuditOp::FederationSelfSet))
        .unwrap();
    store.create(ID, record).unwrap();
    begin(&store, MOVE).unwrap();
    let (engine, calls) = engine(store, StubAdapter::new("stub"));
    (root, engine, calls)
}

#[tokio::test]
async fn a_leaving_login_is_served_until_its_token_ends_and_never_renewed() {
    let (_root, engine, calls) = leaving_engine(&unexpired_oauth_record());
    let served = engine.get(ID, None, false).await.unwrap();
    assert_eq!(served.payload.expose(), b"old-access");
    // More time than the token has, or another token: only a renewal could give that.
    assert!(moving(engine.get(ID, Some(7_200_000), false).await));
    assert!(moving(engine.get(ID, None, true).await));
    crate::engine_tests::report_stale(engine.store(), ID, 1);
    assert!(moving(engine.get(ID, None, false).await));

    // Inside the usual margin before the end, where a login at home is renewed early.
    let mut ending = unexpired_oauth_record();
    ending.oauth.as_mut().unwrap().expires_at_ms = Some(now_ms() + 30_000);
    let (_root, engine, more) = leaving_engine(&ending);
    engine.get(ID, None, false).await.unwrap();

    let mut ended = unexpired_oauth_record();
    ended.oauth.as_mut().unwrap().expires_at_ms = Some(now_ms() - 1);
    let (_root, engine, last) = leaving_engine(&ended);
    assert!(moving(engine.get(ID, None, false).await));
    for calls in [calls, more, last] {
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn a_move_that_begins_after_the_locked_read_prevents_intent_admission() {
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 45);
    store
        .set_federation_self_member_audited(OLD, AuditCtx::vault(AuditOp::FederationSelfSet))
        .unwrap();
    store.create(ID, &unexpired_oauth_record()).unwrap();
    let (engine, calls) = engine(store, StubAdapter::new("stub"));
    engine.set_before_open_intent_hook(|store| {
        begin(store, MOVE).unwrap();
    });
    assert!(matches!(
        engine.get(ID, None, true).await,
        Err(EngineError::Store(StoreOpError::CasMismatch))
    ));
    assert!(engine.store().read_intent(ID).unwrap().is_none());
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// A token that ends in minutes and was stored long enough ago is renewed in the
/// background, but not when the login is on its way: neither when it left before, nor when
/// it leaves after the background renewal has looked at it and before it has the lock.
/// Nothing is recorded as a failed renewal.
#[tokio::test]
async fn an_early_renewal_leaves_a_login_on_its_way_alone() {
    for leaves_in_between in [false, true] {
        let (_root, descriptor) = tmp_descriptor();
        let store = open_store(&descriptor, 46);
        store
            .set_federation_self_member_audited(OLD, AuditCtx::vault(AuditOp::FederationSelfSet))
            .unwrap();
        let mut ending = unexpired_oauth_record();
        ending.oauth.as_mut().unwrap().expires_at_ms = Some(now_ms() + 300_000);
        store.create(ID, &ending).unwrap();
        let incarnation = store.meta(ID).unwrap().incarnation.unwrap();
        let (engine, calls) = engine(store, StubAdapter::new("stub"));
        let engine = engine.with_clock(std::sync::Arc::new(|| now_ms() + EARLY_RENEWAL_LIMIT_MS));
        let calls = || calls.load(std::sync::atomic::Ordering::SeqCst);
        if leaves_in_between {
            let store = std::sync::Arc::clone(engine.store());
            engine.set_after_snapshot_hook(move || {
                begin(&store, MOVE).unwrap();
            });
        } else {
            begin(engine.store(), MOVE).unwrap();
        }

        assert!(engine.renew_ahead(ID, &incarnation).await.is_none());
        assert_eq!(calls(), 0, "leaves in between: {leaves_in_between}");
        let store = engine.store();
        assert_eq!(store.open_login_moves().unwrap().len(), 1);
        assert!(store.recent_auth_events(10).unwrap().is_empty());
        let recorded: i64 = store
            .store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT (SELECT COUNT(*) FROM refresh_outages) \
                         + (SELECT COUNT(*) FROM refresh_intent)",
                    [],
                    |row| row.get(0),
                )
            })
            .unwrap();
        assert_eq!(recorded, 0);
        let served = engine.get(ID, None, false).await.unwrap();
        assert_eq!(served.payload.expose(), b"old-access");

        // At home again, the same call renews it, so the calls above weren't idle for
        // another reason.
        store
            .cancel_unsent_login_move_audited(MOVE, "operator")
            .unwrap();
        engine.renew_ahead(ID, &incarnation).await;
        assert_eq!(calls(), 1);
    }
}

/// The token is all there is of these: nothing could renew them on the way.
#[tokio::test]
async fn a_login_without_renewal_is_served_on_its_way_until_a_program_reports_it() {
    // Claude decides when a one-year token stops working, also after its date.
    for end in [now_ms() + 86_400_000, now_ms() - 1] {
        let (_root, engine, calls) = leaving_engine(&token_login("anthropic", "token", end));
        // Neither a longer life nor another token can be had at the new home either.
        for (min_ttl, force) in [(None, false), (Some(i64::MAX / 4), false), (None, true)] {
            let served = engine.get(ID, min_ttl, force).await.unwrap();
            assert_eq!(served.payload.expose(), b"token");
        }
        crate::engine_tests::report_stale(engine.store(), ID, 1);
        assert!(moving(engine.get(ID, None, false).await));
        // The report goes along, so the new home asks for a new sign-in.
        let body = engine.store().login_move_body(MOVE).unwrap().unwrap();
        assert!(body.token_refused);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}

/// A login that no vault can renew: only an access token and its end.
fn token_login(adapter: &str, token: &str, ends_at_ms: i64) -> VaultRecord {
    let mut record = login("");
    record.refresh_adapter = Some(adapter.into());
    record.expires_at_ms = Some(ends_at_ms);
    record.payload = token.as_bytes().to_vec().into();
    let oauth = record.oauth.as_mut().unwrap();
    oauth.access_token = token.to_string().into();
    oauth.expires_at_ms = Some(ends_at_ms);
    record
}

/// Two vaults that share both ways, the first with this login and the second with its copy.
fn pair_with(record: &VaultRecord) -> (Vault, Vault) {
    let (old, new) = pair();
    old.overwrite_unconditional_audited(ID, record, AuditCtx::admin(AuditOp::Login))
        .unwrap();
    (old, new)
}

#[test]
fn every_kind_of_sign_in_moves_but_a_github_app_and_a_key_do_not() {
    let with = |adapter: &str, refresh: &str| {
        let mut record = login(refresh);
        record.refresh_adapter = Some(adapter.into());
        record
    };
    for (adapter, refresh, refusal) in [
        ("devin", "", None),
        ("digitalocean", "", None),
        // A one-year Claude token, and an MCP server that gives no renewal token.
        ("anthropic", "", None),
        ("mcp", "", None),
        ("anthropic", "refresh", None),
        ("openai", "refresh", None),
        // An adapter that this version doesn't have. The other vault decides.
        ("stub", "refresh", None),
        ("github_app", "key", Some(LoginMoveRefusal::NotMovable)),
    ] {
        let found = check_movable(&with(adapter, refresh)).err();
        assert_eq!(found, refusal, "{adapter}, renewal token {refresh:?}");
    }
}

#[test]
fn a_login_without_renewal_takes_its_token_and_its_end_date_there_and_back() {
    let end = now_ms() + 200 * 86_400_000;
    for adapter in ["anthropic", "devin", "digitalocean", "mcp"] {
        let (old, new) = pair_with(&token_login(adapter, "token", end));
        let name = old.sign_in_name();
        let ends = |vault: &Vault| {
            vault
                .with_raw_conn(|conn| {
                    conn.query_row(
                        "SELECT ends_at_ms FROM credential_token_ends WHERE credential_id = ?1",
                        [ID],
                        |row| row.get::<_, i64>(0),
                    )
                    .optional()
                })
                .unwrap()
        };
        assert_eq!(ends(&old), Some(end), "{adapter}");
        let version = old.meta(ID).unwrap().record_version;

        go(&old, OLD, &new, NEW, MOVE);
        let held = new.get(ID).unwrap();
        assert_eq!(held.payload.expose(), b"token", "{adapter}");
        assert_eq!(new.meta(ID).unwrap().token_ends_at_ms, Some(end));
        assert_eq!(ends(&old), None, "{adapter}: only the new home warns");
        assert_eq!(home_of(&old).as_deref(), Some(NEW));

        go(&new, NEW, &old, OLD, SECOND_MOVE);
        assert_eq!(old.get(ID).unwrap().payload.expose(), b"token");
        assert_eq!(old.meta(ID).unwrap().token_ends_at_ms, Some(end));
        assert_eq!(old.meta(ID).unwrap().record_version, version + 2);
        assert_eq!(old.sign_in_name(), name, "{adapter}: still one sign-in");
        assert_eq!(ends(&new), None, "{adapter}");
        assert_eq!(home_of(&new).as_deref(), Some(OLD));
    }
}

#[test]
fn a_login_without_renewal_that_is_over_needs_a_sign_in_before_it_moves() {
    let refused = |result: Result<LoginMoveOut, StoreOpError>| {
        matches!(result, Err(StoreOpError::NeedsReauth))
    };
    let past = now_ms() - 1;
    let (old, _new) = pair_with(&token_login("devin", "token", past));
    assert!(refused(begin(&old, MOVE)), "its end has passed");

    // The vault serves a Claude token until a program reports it, so its date alone
    // doesn't stop the move.
    let (old, _new) = pair_with(&token_login("anthropic", "token", past));
    begin(&old, MOVE).unwrap();

    let (old, _new) = pair_with(&token_login("anthropic", "token", now_ms() + 86_400_000));
    let version = old.meta(ID).unwrap().record_version;
    crate::engine_tests::report_stale(&old, ID, version);
    assert!(refused(begin(&old, MOVE)), "the provider refused it");
    assert!(old.open_login_moves().unwrap().is_empty());
}

/// Without a renewal token the access token says which sign-in it is.
#[test]
fn the_same_token_stored_again_is_the_same_sign_in_and_does_not_end_its_move() {
    let end = now_ms() + 86_400_000;
    let (old, _new) = pair_with(&token_login("anthropic", "token", end));
    let store = |token: &str| {
        old.overwrite_unconditional_audited(
            ID,
            &token_login("anthropic", token, end),
            AuditCtx::admin(AuditOp::Login),
        )
    };
    let name = old.sign_in_name();
    store("token").unwrap();
    assert_eq!(old.sign_in_name(), name);
    begin(&old, MOVE).unwrap();
    assert!(matches!(
        store("token"),
        Err(StoreOpError::CredentialMoving)
    ));
    store("another").unwrap();
    assert_ne!(old.sign_in_name(), name);
    assert!(old.open_login_moves().unwrap().is_empty());
}

/// A backup brings back a token that still works. It does no harm, and the vault gives it
/// up when it reads the new home's list.
#[test]
fn a_store_that_was_put_back_gives_up_a_login_without_renewal_too() {
    let (mut old, new) = pair_with(&token_login("anthropic", "token", now_ms() + 86_400_000));
    old.back_up();
    go(&old, OLD, &new, NEW, MOVE);
    old.put_back();
    assert_eq!(old.get(ID).unwrap().payload.expose(), b"token");
    let version = new.meta(ID).unwrap().record_version;
    apply_list(&old, NEW, version, listed_for(&new, OLD));
    assert!(matches!(old.get(ID), Err(StoreOpError::NotFound)));
    assert_eq!(home_of(&old).as_deref(), Some(NEW));
    assert_eq!(new.get(ID).unwrap().payload.expose(), b"token");
}

#[test]
fn a_copy_that_went_on_is_told_from_one_that_is_gone() {
    let (old, new) = pair();
    assert!(!new.copy_went_on(ID, OLD).unwrap(), "still the same copy");
    go(&old, OLD, &new, NEW, MOVE);
    assert!(new.copy_went_on(ID, OLD).unwrap(), "taken by this vault");

    let third = Vault::new(44, THIRD);
    assert!(!third.copy_went_on(ID, OLD).unwrap(), "gone");
    third.copy_from(NEW);
    assert!(
        third.copy_went_on(ID, OLD).unwrap(),
        "now from another home"
    );
    assert!(!third.copy_went_on(ID, NEW).unwrap());

    // A sign-in of this vault's own under the same id is another login.
    let own = Vault::new(48, THIRD);
    own.create(ID, &login("own")).unwrap();
    assert!(!own.copy_went_on(ID, OLD).unwrap());
}
