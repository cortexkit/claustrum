use super::*;
use crate::recovery::{lock_row::AcceptedLockEntry, lock_vectors_test::self_signed_body};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Value};

const ACCOUNT: &str = "01K00000000000000000000080";
const FOREIGN_ACCOUNT: &str = "01K00000000000000000000081";

fn key(seed: u8) -> RecoveryKey {
    RecoveryKey::new([seed; 32])
}

fn root(key: &RecoveryKey) -> LockEntry {
    LockEntry::build(ACCOUNT, key, None, None).unwrap()
}

fn child(key: &RecoveryKey, previous: &LockEntry, previous_key: &RecoveryKey) -> LockEntry {
    let previous = previous.validate(ACCOUNT).unwrap();
    LockEntry::build(ACCOUNT, key, Some(&previous), Some(previous_key)).unwrap()
}

fn accepted(entry: &LockEntry) -> RecoveryLockRow {
    let verified = entry.validate(ACCOUNT).unwrap();
    RecoveryLockRow {
        accepted: Some(AcceptedLockEntry {
            entry: entry.clone(),
            recovery_key_id: verified.recovery_key_id().to_owned(),
            entry_sha256: verified.link().body_sha256,
            file_sha256: [0; 32],
        }),
        ..RecoveryLockRow::new(ACCOUNT)
    }
}

fn no_peers() -> LockPeerSnapshot<'static> {
    LockPeerSnapshot {
        paired_computers: Some(0),
        ..Default::default()
    }
}

fn snapshot<'a>(peers: &'a [LockPeer<'a>], complete: bool) -> LockPeerSnapshot<'a> {
    LockPeerSnapshot {
        paired_computers: Some(peers.len()),
        complete,
        peers,
    }
}

fn decide(
    history: &[LockEntry],
    own: Option<&RecoveryKey>,
    row: Option<&RecoveryLockRow>,
    peers: &LockPeerSnapshot<'_>,
) -> LockSyncPlan {
    plan_lock_sync(
        &LockSyncInput {
            account_id: ACCOUNT,
            entries: history,
            copy_recovery_key_id: None,
            can_add: false,
        },
        own,
        row,
        peers,
    )
    .unwrap()
}

fn assert_accepts(plan: LockSyncPlan, entry: &LockEntry) {
    assert_eq!(plan.action, LockAction::AcceptNewest);
    assert_eq!(plan.newest.unwrap().entry(), entry);
    assert_eq!(plan.verdict, None);
}

fn assert_waits(plan: LockSyncPlan, entry: &LockEntry) {
    assert_eq!(plan.action, LockAction::Wait(entry.clone()));
    assert_eq!(plan.newest.as_ref().unwrap().entry(), entry);
    assert_verdict(&plan, LockVerdictReason::EntryWaits);
}

fn assert_verdict(plan: &LockSyncPlan, reason: LockVerdictReason) {
    assert_eq!(
        plan.verdict,
        Some(LockVerdict {
            entry_sha256: plan.newest.as_ref().unwrap().link().body_sha256,
            reason
        })
    );
}

fn change_body(entry: &LockEntry, signer: &RecoveryKey, member: &str, value: Value) -> LockEntry {
    let mut body: Value = serde_json::from_slice(&entry.body_bytes()).unwrap();
    body[member] = value;
    self_signed_body(signer, &serde_jcs::to_vec(&body).unwrap())
}

fn change_envelope(entry: &LockEntry, member: &str, value: Value) -> LockEntry {
    let mut envelope = serde_json::to_value(entry).unwrap();
    envelope[member] = value;
    serde_json::from_value(envelope).unwrap()
}

#[test]
fn leaves_out_unusable_entries_before_between_and_after_a_chain() {
    let (a_key, b_key, c_key, noise_key) = (key(1), key(2), key(3), key(4));
    let a = root(&a_key);
    let b = child(&b_key, &a, &a_key);
    let c = child(&c_key, &b, &b_key);
    let noise = root(&noise_key);
    let row = accepted(&a);
    let mut noncanonical = noise.body_bytes();
    noncanonical.push(b' ');
    let rubbish = [
        self_signed_body(&noise_key, b"not JSON"),
        self_signed_body(&noise_key, &noncanonical),
        change_body(&noise, &noise_key, "number", json!(1)),
        LockEntry::build(FOREIGN_ACCOUNT, &noise_key, None, None).unwrap(),
        change_body(&noise, &noise_key, "sign_ed25519", json!("AA")),
        change_body(
            &noise,
            &noise_key,
            "lock_x25519",
            json!(URL_SAFE_NO_PAD.encode([0; 32])),
        ),
        change_body(
            &noise,
            &noise_key,
            "lock_ml_kem_768",
            json!(URL_SAFE_NO_PAD.encode([255; 1184])),
        ),
        change_envelope(&noise, "signature_b64url", json!("")),
        change_envelope(
            &noise,
            "signature_b64url",
            json!(URL_SAFE_NO_PAD.encode([0; 64])),
        ),
        change_envelope(
            &noise,
            "body_b64url",
            json!(URL_SAFE_NO_PAD.encode([0; 8193])),
        ),
    ];
    for bad in &rubbish {
        assert!(bad.validate(ACCOUNT).is_err());
        let history = [
            bad.clone(),
            a.clone(),
            b.clone(),
            bad.clone(),
            c.clone(),
            bad.clone(),
        ];
        assert_accepts(decide(&history, None, Some(&row), &no_peers()), &c);
    }
    for row in [None, Some(&row)] {
        let plan = decide(&rubbish, None, row, &no_peers());
        assert_eq!(plan.action, LockAction::Neither);
        assert!(plan.newest.is_none());
        assert!(plan.verdict.is_none());
    }
}

#[test]
fn duplicate_bodies_keep_their_first_usable_place() {
    let (a_key, b_key, c_key) = (key(5), key(6), key(7));
    let a = root(&a_key);
    let b = child(&b_key, &a, &a_key);
    let c = child(&c_key, &b, &b_key);
    let bad_b = change_envelope(&b, "signature_b64url", json!(""));
    let history = [bad_b, a.clone(), b.clone(), c.clone(), b, a.clone()];
    assert_accepts(decide(&history, None, Some(&accepted(&a)), &no_peers()), &c);
}

#[test]
fn accepts_a_full_window_with_any_trusted_anchor_or_no_accepted_entry() {
    let start_key = key(8);
    let start = root(&start_key);
    let mut history = vec![start.clone()];
    let mut previous_key = start_key;
    for seed in 9..=72 {
        let next = key(seed);
        history.push(child(&next, history.last().unwrap(), &previous_key));
        previous_key = next;
    }
    let window = &history[1..];
    assert_eq!(window.len(), 64);
    for row in [None, Some(accepted(&history[32])), Some(accepted(&start))] {
        assert_accepts(
            decide(window, None, row.as_ref(), &no_peers()),
            window.last().unwrap(),
        );
    }
    let gap = &history[2..];
    assert_waits(
        decide(gap, None, Some(&accepted(&start)), &no_peers()),
        gap.last().unwrap(),
    );
}

#[test]
fn follows_links_by_digest_even_when_parents_are_out_of_order() {
    let (a_key, b_key, c_key, d_key) = (key(73), key(74), key(75), key(76));
    let a = root(&a_key);
    let b = child(&b_key, &a, &a_key);
    let c = child(&c_key, &b, &b_key);
    let d = child(&d_key, &c, &c_key);
    let row = accepted(&a);
    let history = [c, b, d.clone()];
    assert_accepts(decide(&history, None, Some(&row), &no_peers()), &d);
}

#[test]
fn demands_both_signatures_on_the_path_but_not_before_the_accepted_entry() {
    let (older_key, a_key, b_key, c_key) = (key(77), key(78), key(79), key(80));
    let older = root(&older_key);
    let a = child(&a_key, &older, &older_key);
    let b = child(&b_key, &a, &a_key);
    let c = child(&c_key, &b, &b_key);
    let row = accepted(&a);
    let broken = json!(URL_SAFE_NO_PAD.encode([0; 64]));
    let bad_older = change_envelope(&older, "signature_b64url", broken.clone());
    let bad_b = change_envelope(&b, "signature_b64url", broken.clone());
    let broken_link = change_envelope(&b, "previous_signature_b64url", broken);
    assert_accepts(
        decide(
            &[bad_older, a.clone(), b, c.clone()],
            None,
            Some(&row),
            &no_peers(),
        ),
        &c,
    );
    for intermediate in [bad_b, broken_link] {
        assert_waits(
            decide(
                &[a.clone(), intermediate, c.clone()],
                None,
                Some(&row),
                &no_peers(),
            ),
            &c,
        );
        assert!(check_confirmation(&c, None, &row, &no_peers()).is_ok());
    }
}

#[test]
fn a_bad_previous_signature_in_the_middle_of_a_chain_makes_the_tip_wait() {
    let (a_key, b_key, c_key, d_key) = (key(120), key(121), key(122), key(123));
    let a = root(&a_key);
    let b = child(&b_key, &a, &a_key);
    let c = child(&c_key, &b, &b_key);
    let d = child(&d_key, &c, &c_key);
    let row = accepted(&a);
    let broken_c = change_envelope(
        &c,
        "previous_signature_b64url",
        json!(URL_SAFE_NO_PAD.encode([0; 64])),
    );
    assert!(broken_c.validate(ACCOUNT).is_ok());
    assert_accepts(
        decide(&[b.clone(), c, d.clone()], None, Some(&row), &no_peers()),
        &d,
    );
    assert_waits(
        decide(&[b, broken_c, d.clone()], None, Some(&row), &no_peers()),
        &d,
    );
}

#[test]
fn rejects_a_row_from_another_account_even_without_an_accepted_entry() {
    let input = LockSyncInput {
        account_id: ACCOUNT,
        entries: &[],
        copy_recovery_key_id: None,
        can_add: false,
    };
    let row = RecoveryLockRow::new(FOREIGN_ACCOUNT);
    assert!(plan_lock_sync(&input, None, Some(&row), &no_peers()).is_err());
}

#[test]
fn accepts_the_kept_body_or_equal_halves_but_does_not_follow_a_cut_or_fork() {
    let (a_key, b_key, c_key) = (key(81), key(82), key(83));
    let a = root(&a_key);
    let b = child(&b_key, &a, &a_key);
    let restart = root(&b_key);
    let fork = child(&c_key, &a, &a_key);
    let row = accepted(&b);
    for next in [&b, &restart] {
        assert_accepts(
            decide(std::slice::from_ref(next), None, Some(&row), &no_peers()),
            next,
        );
    }
    for next in [&a, &fork] {
        assert_waits(
            decide(std::slice::from_ref(next), None, Some(&row), &no_peers()),
            next,
        );
    }
}

#[test]
fn self_signed_foreign_tip_waits_but_a_new_tip_signed_by_the_kept_key_is_accepted() {
    let (own, foreign) = (key(84), key(85));
    let right = root(&own);
    let foreign = root(&foreign);
    let row = accepted(&right);
    let mut history = vec![right.clone(), foreign.clone()];
    assert_waits(decide(&history, None, Some(&row), &no_peers()), &foreign);

    // The correction names the trusted body, not the unrelated tip before it.
    let correction = child(&own, &right, &own);
    history.push(correction.clone());
    assert_accepts(decide(&history, None, Some(&row), &no_peers()), &correction);
}

#[test]
fn own_key_has_priority_over_peer_reports_and_confirmation() {
    let (own, other) = (key(86), key(87));
    let right = root(&own);
    let id = recovery_key_id(&own);
    let wrong = change_body(&root(&other), &other, "recovery_key_id", json!(id));
    let digest = wrong.validate(ACCOUNT).unwrap().halves().halves_sha256();
    let reports = [LockPeer {
        recovery_key_id: Some(&id),
        halves_sha256: Some(&digest),
    }];
    let peers = snapshot(&reports, true);

    assert_accepts(
        decide(
            std::slice::from_ref(&right),
            Some(&own),
            Some(&accepted(&wrong)),
            &peers,
        ),
        &right,
    );
    let plan = decide(std::slice::from_ref(&wrong), Some(&own), None, &peers);
    assert_eq!(plan.action, LockAction::Neither);
    assert_verdict(&plan, LockVerdictReason::OwnKeyDiffers);

    let row = RecoveryLockRow::new(ACCOUNT);
    assert!(check_confirmation(&wrong, Some(&own), &row, &peers).is_err());
    assert!(check_confirmation(&right, Some(&own), &row, &peers).is_ok());
}

#[test]
fn a_parent_with_the_own_key_id_but_other_halves_is_not_a_trusted_anchor() {
    let (own, other, next) = (key(86), key(87), key(88));
    let own_parent = root(&own);
    let other_parent = change_body(
        &root(&other),
        &other,
        "recovery_key_id",
        json!(recovery_key_id(&own)),
    );
    let peers = LockPeerSnapshot {
        paired_computers: Some(1),
        ..Default::default()
    };

    let next_from_own = child(&next, &own_parent, &own);
    assert_accepts(
        decide(
            &[own_parent, next_from_own.clone()],
            Some(&own),
            None,
            &peers,
        ),
        &next_from_own,
    );

    let next_from_other = child(&next, &other_parent, &other);
    let plan = decide(&[other_parent, next_from_other], Some(&own), None, &peers);
    assert_eq!(plan.action, LockAction::Neither);
    assert_eq!(plan.verdict, None);
}

#[test]
fn open_files_exclude_a_lock_that_claims_the_own_id_with_other_halves() {
    use crate::{
        recovery::{lock_coverage::open_recovery_files, lock_file::write_lock_file},
        test_support::TestTempDir,
        MasterKey,
    };

    let (own, other) = (key(86), key(87));
    let own_id = recovery_key_id(&own);
    let lock = change_body(&root(&other), &other, "recovery_key_id", json!(own_id));
    let path = TestTempDir::new("recovery-lock-other-halves");
    let master = MasterKey::from_bytes([41; 32]);
    let mut row = accepted(&lock);
    row.accepted.as_mut().unwrap().file_sha256 =
        write_lock_file(path.path(), &lock.validate(ACCOUNT).unwrap(), &master).unwrap();
    assert!(!row.peer_contradicts_accepted);

    let opens_with = |own| {
        open_recovery_files(path.path(), master.key_id(), own, false, Some(&row)).opens_with()
    };
    assert_eq!(opens_with(None), [own_id]);
    // Without a wrapped master-key file, a nonempty result could only come from the lock file.
    assert!(opens_with(Some(&own)).is_empty());
}

#[test]
fn a_familiar_id_with_other_halves_needs_an_unopposed_voucher_to_wait() {
    let (own, other) = (key(88), key(89));
    let right = root(&own);
    let id = recovery_key_id(&own);
    let wrong = change_body(&root(&other), &other, "recovery_key_id", json!(id));
    let wrong_digest = wrong.validate(ACCOUNT).unwrap().halves().halves_sha256();
    let right_digest = right.validate(ACCOUNT).unwrap().halves().halves_sha256();
    let reports = [
        LockPeer {
            recovery_key_id: Some(&id),
            halves_sha256: Some(&right_digest),
        },
        LockPeer {
            recovery_key_id: Some(&id),
            halves_sha256: Some(&wrong_digest),
        },
    ];
    let row = accepted(&wrong);
    let history = [right.clone()];
    for peers in [no_peers(), snapshot(&reports[1..], true)] {
        let plan = decide(&history, None, Some(&row), &peers);
        assert_eq!(plan.action, LockAction::Neither);
        assert_verdict(&plan, LockVerdictReason::KnownIdOtherHalves);
        assert!(check_confirmation(&right, None, &row, &peers).is_err());
    }

    for peers in [snapshot(&reports[..1], false), snapshot(&reports, true)] {
        let plan = decide(&history, None, Some(&row), &peers);
        assert_eq!(plan.action, LockAction::Neither);
        assert_eq!(plan.state(true), LockSyncState::WrongEntry);
        assert!(plan.peer_contradicts_accepted);
        assert_eq!(
            plan.verdict,
            Some(verdict_for(
                &wrong.validate(ACCOUNT).unwrap(),
                LockVerdictReason::PeerDiffers
            ))
        );
        assert!(check_confirmation(&right, None, &row, &peers).is_err());
    }

    let vouched = snapshot(&reports[..1], true);
    assert_waits(decide(&history, None, Some(&row), &vouched), &right);
    assert!(check_confirmation(&right, None, &row, &vouched).is_ok());
}

#[test]
fn first_entry_depends_only_on_the_complete_current_peer_snapshot() {
    let (own, other) = (key(90), key(91));
    let id = recovery_key_id(&own);
    let other_id = recovery_key_id(&other);
    let wrong_digest = LockPublicHalves::derive(&other).unwrap().halves_sha256();
    let entry = root(&own);
    let history = [entry.clone()];
    let reports = [
        LockPeer {
            recovery_key_id: None,
            halves_sha256: Some(&wrong_digest),
        },
        LockPeer {
            recovery_key_id: Some(&id),
            halves_sha256: Some("not hex"),
        },
        LockPeer {
            recovery_key_id: Some(&other_id),
            halves_sha256: Some(&wrong_digest),
        },
        LockPeer {
            recovery_key_id: Some(&id),
            halves_sha256: Some(&wrong_digest),
        },
    ];
    for peers in [LockPeerSnapshot::default(), snapshot(&reports, false)] {
        let plan = decide(&history, None, None, &peers);
        assert_eq!(plan.action, LockAction::Neither);
        assert_eq!(plan.verdict, None);
    }
    for peers in [no_peers(), snapshot(&reports[..2], true)] {
        assert_accepts(decide(&history, None, None, &peers), &entry);
    }
    assert_waits(
        decide(&history, None, None, &snapshot(&reports[..3], true)),
        &entry,
    );
    let plan = decide(&history, None, None, &snapshot(&reports, true));
    assert_eq!(plan.action, LockAction::Neither);
    assert_verdict(&plan, LockVerdictReason::KnownIdOtherHalves);
    assert!(check_confirmation(
        &entry,
        None,
        &RecoveryLockRow::new(ACCOUNT),
        &snapshot(&reports, true)
    )
    .is_err());
}

#[test]
fn an_incomplete_snapshot_keeps_the_wait_and_verdict_only_for_the_same_tip() {
    let (a_key, b_key) = (key(92), key(93));
    let a = root(&a_key);
    let b = root(&b_key);
    let id = recovery_key_id(&b_key);
    let reports = [LockPeer {
        recovery_key_id: Some(&id),
        halves_sha256: None,
    }];
    let present = snapshot(&reports, true);
    let partial = snapshot(&reports, false);

    let first = decide(std::slice::from_ref(&a), None, None, &present);
    assert_eq!(first.action, LockAction::Wait(a.clone()));
    assert_verdict(&first, LockVerdictReason::EntryWaits);
    let row = RecoveryLockRow {
        waiting: Some(a.clone()),
        verdict: first.verdict,
        ..RecoveryLockRow::new(ACCOUNT)
    };
    assert_waits(
        decide(std::slice::from_ref(&a), None, Some(&row), &partial),
        &a,
    );
    for history in [std::slice::from_ref(&b), &[]] {
        let plan = decide(history, None, Some(&row), &partial);
        assert_eq!(plan.action, LockAction::Neither);
        assert_eq!(plan.verdict, None);
    }
    assert_accepts(
        decide(std::slice::from_ref(&b), None, Some(&row), &present),
        &b,
    );
    assert_accepts(
        decide(std::slice::from_ref(&a), Some(&a_key), Some(&row), &partial),
        &a,
    );
}

#[test]
fn an_incomplete_snapshot_cannot_turn_a_known_conflict_into_acceptance() {
    let (a_key, b_key, other) = (key(94), key(95), key(96));
    let a = root(&a_key);
    let b = child(&b_key, &a, &a_key);
    let mut row = accepted(&a);
    let id = recovery_key_id(&b_key);
    let wrong_digest = LockPublicHalves::derive(&other).unwrap().halves_sha256();
    let reports = [LockPeer {
        recovery_key_id: Some(&id),
        halves_sha256: Some(&wrong_digest),
    }];
    let history = std::slice::from_ref(&b);
    let with_report = decide(history, None, Some(&row), &snapshot(&reports, true));
    assert_eq!(with_report.action, LockAction::Neither);
    assert_verdict(&with_report, LockVerdictReason::KnownIdOtherHalves);
    row.verdict = with_report.verdict;

    let after_disconnect = decide(history, None, Some(&row), &LockPeerSnapshot::default());
    assert_eq!(after_disconnect.action, LockAction::Neither);
    assert_eq!(after_disconnect.verdict, row.verdict);
    let no_report = [LockPeer {
        recovery_key_id: Some(&id),
        halves_sha256: None,
    }];
    assert_accepts(
        decide(history, None, Some(&row), &snapshot(&no_report, true)),
        &b,
    );
}

#[test]
fn a_contradicted_entry_is_not_an_anchor_and_only_a_vouched_entry_can_wait() {
    let (a_key, b_key, correct) = (key(97), key(98), key(99));
    let a = root(&a_key);
    let b = child(&b_key, &a, &a_key);
    let a_id = recovery_key_id(&a_key);
    let b_id = recovery_key_id(&b_key);
    let other_digest = LockPublicHalves::derive(&correct).unwrap().halves_sha256();
    let b_digest = LockPublicHalves::derive(&b_key).unwrap().halves_sha256();
    let reports = [
        LockPeer {
            recovery_key_id: Some(&a_id),
            halves_sha256: Some(&other_digest),
        },
        LockPeer {
            recovery_key_id: Some(&b_id),
            halves_sha256: Some(&b_digest),
        },
    ];
    let history = std::slice::from_ref(&b);
    let mut row = accepted(&a);
    let opposed = snapshot(&reports[..1], true);
    let plan = decide(history, None, Some(&row), &opposed);
    assert_eq!(plan.action, LockAction::Neither);
    assert_eq!(plan.state(true), LockSyncState::WrongEntry);
    assert!(plan.peer_contradicts_accepted);
    assert!(check_confirmation(&b, None, &row, &opposed).is_err());

    let c = root(&b_key);
    let unlinked = std::slice::from_ref(&c);
    let ordinary_wait = decide(unlinked, None, Some(&row), &no_peers());
    assert_eq!(ordinary_wait.action, LockAction::Wait(c.clone()));
    row.waiting = Some(c.clone());
    row.verdict = ordinary_wait.verdict;
    let new_partial_report = snapshot(&reports[..1], false);
    let retained = decide(unlinked, None, Some(&row), &new_partial_report);
    assert_eq!(retained.action, LockAction::Wait(c.clone()));
    assert_eq!(retained.verdict, row.verdict);
    assert!(retained.peer_contradicts_accepted);
    assert!(check_confirmation(&c, None, &row, &new_partial_report).is_err());

    let vouched = snapshot(&reports, true);
    let wait = decide(history, None, Some(&row), &vouched);
    assert_eq!(wait.state(true), LockSyncState::NeedsPerson);
    assert_eq!(wait.action, LockAction::Wait(b.clone()));
    assert!(wait.peer_contradicts_accepted);
    row.peer_contradicts_accepted = true;
    row.waiting = Some(b.clone());
    row.verdict = wait.verdict;
    let partial = snapshot(&reports[1..], false);
    assert!(check_confirmation(&b, None, &row, &partial).is_err());
    assert!(check_confirmation(&b, None, &row, &snapshot(&[], true)).is_err());
    assert!(check_confirmation(&b, None, &row, &vouched).is_ok());
    let resumed = decide(history, None, Some(&row), &partial);
    assert_eq!(resumed.action, LockAction::Wait(b));
    assert_eq!(resumed.verdict, row.verdict);
    assert!(resumed.peer_contradicts_accepted);
    for history in [std::slice::from_ref(&a), &[]] {
        let next = decide(history, None, Some(&row), &partial);
        assert_eq!(next.action, LockAction::Neither);
        assert_eq!(next.state(true), LockSyncState::WrongEntry);
        assert!(next.peer_contradicts_accepted);
    }
    let own = decide(std::slice::from_ref(&a), Some(&a_key), Some(&row), &opposed);
    assert!(!own.peer_contradicts_accepted);
    assert_accepts(own, &a);
}

fn check_confirmation(
    entry: &LockEntry,
    own: Option<&RecoveryKey>,
    row: &RecoveryLockRow,
    peers: &LockPeerSnapshot<'_>,
) -> Result<(), InvalidLockEntry> {
    check_lock_confirmation_entry(&entry.validate(ACCOUNT)?, own, row, peers)
}

#[test]
fn lock_confirm_replaces_a_wrong_first_entry_only_with_current_peer_support() {
    use crate::{
        contract::{MODULE_ID, STORAGE_NAMESPACE},
        recovery::lock_file::{read_lock_file, LockRead},
        store::EncryptedStore,
        test_support::{open_ready_sqlite, TestTempDir},
        MasterKey,
    };
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};

    let dir = TestTempDir::new("confirm-recovery-lock-vouched");
    let sqlite = open_ready_sqlite(&StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    let master = MasterKey::from_bytes([41; 32]);
    let key_id = master.key_id();
    EncryptedStore::migrate(&sqlite).unwrap();
    let store = EncryptedStore::open(sqlite, master).unwrap();
    let (own, other) = (key(97), key(98));
    let id = recovery_key_id(&own);
    let wrong = change_body(&root(&other), &other, "recovery_key_id", json!(id));
    let input = |entries| LockSyncInput {
        account_id: ACCOUNT,
        entries,
        copy_recovery_key_id: Some(&id),
        can_add: true,
    };

    let history = [wrong.clone()];
    let result = store
        .sync_recovery_lock(dir.path(), input(&history), None, &no_peers())
        .unwrap();
    assert_eq!(result.state, LockSyncState::Covered);
    let offer = plan_lock_sync(&input(&history), Some(&own), None, &no_peers())
        .unwrap()
        .add
        .unwrap();
    let correct = offer.validate(ACCOUNT).unwrap();
    assert!(correct.link().previous_sha256.is_none());

    let digest = correct.halves().halves_sha256();
    let report = [LockPeer {
        recovery_key_id: Some(&id),
        halves_sha256: Some(&digest),
    }];
    let peers = snapshot(&report, true);
    let result = store
        .sync_recovery_lock(dir.path(), input(&history), None, &peers)
        .unwrap();
    assert_eq!(result.state, LockSyncState::WrongEntry);
    assert!(result.opens_with.is_empty());
    let history = [wrong, offer.clone()];
    let result = store
        .sync_recovery_lock(dir.path(), input(&history), None, &peers)
        .unwrap();
    assert_eq!(result.state, LockSyncState::NeedsPerson);
    assert!(result.opens_with.is_empty());
    let row = store.read_recovery_lock().unwrap().unwrap();
    assert_eq!(row.waiting.as_ref(), Some(&offer));
    assert!(check_lock_confirmation_entry(&correct, None, &row, &no_peers()).is_err());
    assert!(
        check_lock_confirmation_entry(&correct, None, &row, &snapshot(&report, false)).is_err()
    );
    check_lock_confirmation_entry(&correct, None, &row, &peers).unwrap();
    store
        .accept_waiting_recovery_lock(dir.path(), &row, &correct, "operator_app:alfonso-desktop")
        .unwrap();
    assert!(store
        .accept_waiting_recovery_lock(dir.path(), &row, &correct, "operator_app:alfonso-desktop")
        .is_err());
    let LockRead::Present(file) = read_lock_file(dir.path(), key_id).unwrap() else {
        panic!("expected a published lock");
    };
    assert_eq!(file.open(&own).unwrap().key_id(), key_id);
    assert!(file.open(&other).is_err());
}

#[test]
fn a_link_to_the_own_key_can_replace_a_bad_accepted_anchor() {
    let (own, impostor, newer) = (key(100), key(101), key(102));
    let wrong = change_body(
        &root(&impostor),
        &impostor,
        "recovery_key_id",
        json!(recovery_key_id(&own)),
    );
    let row = accepted(&wrong);
    let right = root(&own);
    for newest in [root(&newer), child(&newer, &wrong, &impostor)] {
        let plan = decide(
            &[right.clone(), newest],
            Some(&own),
            Some(&row),
            &no_peers(),
        );
        assert_eq!(plan.action, LockAction::Neither);
        assert_eq!(plan.state(true), LockSyncState::WrongEntry);
        assert_eq!(
            plan.verdict,
            Some(verdict_for(
                &wrong.validate(ACCOUNT).unwrap(),
                LockVerdictReason::OwnKeyDiffers
            ))
        );
    }
    let next = child(&newer, &right, &own);
    assert_accepts(
        decide(&[right, next.clone()], Some(&own), Some(&row), &no_peers()),
        &next,
    );
}

#[test]
fn each_foreign_tip_gets_a_new_offer_linked_to_the_kept_key() {
    let own = key(103);
    let own_id = recovery_key_id(&own);
    let right = root(&own);
    let mut row = accepted(&right);
    let mut history = vec![right.clone()];
    let mut previous = right.validate(ACCOUNT).unwrap();
    for foreign in 104..107 {
        history.push(root(&key(foreign)));
        let input = LockSyncInput {
            account_id: ACCOUNT,
            entries: &history,
            copy_recovery_key_id: Some(&own_id),
            can_add: true,
        };
        let plan = plan_lock_sync(&input, Some(&own), Some(&row), &no_peers()).unwrap();
        assert_eq!(plan.state(true), LockSyncState::NeedsPerson);
        let offer = plan.add.unwrap();
        assert!(!history
            .iter()
            .any(|entry| entry.body_bytes() == offer.body_bytes()));
        let verified = offer.validate(ACCOUNT).unwrap();
        assert!(verified.verify_previous(&previous));
        previous = verified;
        row.prepared = plan.prepared;
        history.push(offer.clone());
        assert_accepts(decide(&history, None, Some(&row), &no_peers()), &offer);
    }
}

#[test]
fn usable_history_and_file_availability_determine_coverage_independently_of_offers() {
    let own = key(107);
    let id = recovery_key_id(&own);
    let entry = root(&own);
    let plan = decide(std::slice::from_ref(&entry), Some(&own), None, &no_peers());
    assert_eq!(plan.state(true), LockSyncState::Covered);
    assert_eq!(plan.state(false), LockSyncState::Waiting);

    let rubbish = [change_envelope(&entry, "signature_b64url", json!(""))];
    let input = LockSyncInput {
        account_id: ACCOUNT,
        entries: &rubbish,
        copy_recovery_key_id: Some(&id),
        can_add: true,
    };
    let plan = plan_lock_sync(&input, Some(&own), None, &no_peers()).unwrap();
    assert_eq!(plan.state(false), LockSyncState::Waiting);
    assert_eq!(plan.add, Some(entry));
}
