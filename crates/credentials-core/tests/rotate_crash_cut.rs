//! The master-key-rotation crash-cut conformance test (a §13 ship-gate
//! requirement, the rotate analogue of the kill-9 mid-refresh test).
//!
//! For EACH cut point in the two-slot key handover, spawns the `rotate_cut_helper`
//! process, lets it drive the handover and park right after that step, sends a REAL
//! SIGKILL, then re-opens the SAME vault as a fresh process would and asserts it
//! NEVER bricks: crash-safe resolve (`resolve_for_db`) finds the key-store slot
//! whose fingerprint matches the database, the seeded credential is still readable,
//! and the audit chain still verifies. Also asserts a genuinely wrong key still
//! fails closed (so "never bricks" did not become "opens under anything").
//!
//! The cut points (the on-disk states a crash leaves):
//!   stage   — `next` written, database still under the OLD key  -> resolves to current
//!   rewrap  — database rewrapped under the NEW key, not promoted -> resolves to next
//!   promote — promoted (current = new key, next cleared)         -> resolves to current
//!
//! Only built under `rotate-test-seam` (the helper binary requires it). Unix-only:
//! relies on SIGKILL + the kernel releasing the advisory lease on process death.

#![cfg(all(unix, feature = "rotate-test-seam"))]

use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use credentials_core::key::MasterKey;
use credentials_core::resolver::{self, KeySlot, KeySource, MasterKeyError, ResolverConfig};
use credentials_core::store::{EncryptedStore, StoreOpError};
use credentials_core::test_support::TestTempDir;

mod common;

/// Spawn the helper at one cut point, wait for it to park, SIGKILL it, and return
/// the rig dir so the caller can re-open the vault from the killed-at-cut state.
fn kill_at_cut(cut: &str) -> TestTempDir {
    kill_at_cut_with_staging(cut, false)
}

fn kill_at_cut_with_staging(cut: &str, staging: bool) -> TestTempDir {
    // Unique per CALL, not per cut. Keying on the cut name alone collided the moment a
    // second test reused a cut: both rigs resolved to one directory, the second helper
    // found a provisioned key slot and panicked, and the failure surfaced in whichever
    // test lost the race rather than in the one that was added. The counter makes the
    // rig private to a call the way the test reads as if it already were.
    static RIG_SEQ: AtomicU32 = AtomicU32::new(0);
    let root = TestTempDir::new(format!(
        "ck-cred-rotate-cut-{}-{}-{}",
        cut,
        std::process::id(),
        RIG_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let data_dir = root.join("data");
    let key_dir = root.join("secrets");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&key_dir).unwrap();
    let db_path = data_dir.join("store.db");
    let marker = root.join("ready.marker");

    let helper = common::warmed(env!("CARGO_BIN_EXE_rotate_cut_helper"));
    let mut command = std::process::Command::new(helper);
    if staging {
        command.env("CK_ROTATE_TEST_WITH_AGENT_MOVE", "1");
    }
    let mut child = command
        .arg(db_path.to_string_lossy().to_string())
        .arg(key_dir.to_string_lossy().to_string())
        .arg(marker.to_string_lossy().to_string())
        .arg(cut)
        .spawn()
        .expect("spawn rotate_cut_helper");

    // Wait until the helper parks at the requested cut point.
    let deadline = Instant::now() + Duration::from_secs(30);
    while !marker.exists() {
        if Instant::now() > deadline {
            let _ = child.kill();
            // NAME WHAT DISCRIMINATES. "Never reached the cut" is equally true of a
            // helper that hung mid-rotation, one that could not start at all, and a
            // machine so loaded that a first-run link plus five parallel rotations
            // blew the budget — which is what a cold run after a rebuild looks like,
            // and the only shape observed so far. Without the rig state in the
            // message, a load problem reads as a rotation defect.
            panic!(
                "helper never reached cut '{cut}' within 30s\n\
                 rig: {}\n\
                 store.db exists: {}   key slots present: {}\n\
                 (all cuts timing out together points at load or a build, not at the \
                 rotation; one cut timing out alone points at that cut)",
                root.display(),
                db_path.exists(),
                std::fs::read_dir(&key_dir).map(|d| d.count()).unwrap_or(0),
            );
        }
        if let Ok(Some(status)) = child.try_wait() {
            panic!("helper exited early ({status:?}) before parking at '{cut}'");
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    // SIGKILL at the cut: uncatchable, no destructors — a true crash at this point.
    child.kill().expect("SIGKILL helper");
    let status = child.wait().expect("reap helper");
    assert_eq!(
        status.signal(),
        Some(9),
        "helper died by SIGKILL, got {status:?}"
    );

    root
}

/// Re-open the vault crash-safely from a killed-at-cut rig and assert it never
/// bricks: resolve finds the matching slot, the credential is readable, the chain
/// verifies. Returns the resolved key's fingerprint (hex) for cross-cut assertions.
fn assert_reopens_clean(root: &Path) -> String {
    assert_reopens_clean_with_staging(root, false)
}

fn assert_reopens_clean_with_staging(root: &Path, staging: bool) -> String {
    let data_dir = root.join("data");
    let key_dir = root.join("secrets");
    let db_path = data_dir.join("store.db");
    let config = ResolverConfig {
        data_dir: data_dir.clone(),
        source: KeySource::OperatorPath {
            path: key_dir.join("master.key"),
        },
    };
    let descriptor = StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: db_path.to_string_lossy().into_owned(),
        },
    };

    // The crash-safe open path a fresh daemon/CLI would run: open store, read the
    // database's plaintext key fingerprint, resolve the matching key-store slot.
    let store = open_sqlite(&descriptor).expect("reopen after kill");
    EncryptedStore::migrate(&store).expect("migrate");
    let db_key_id = EncryptedStore::read_db_key_id(&store)
        .expect("read db key id")
        .expect("vault has an audit-key row");
    let key = resolver::resolve_for_db(&config, db_key_id)
        .expect("crash-safe resolve must find a matching slot (no brick)");
    let key_hex = key.key_id().to_hex();

    let store = EncryptedStore::open(store, key).expect("open vault under resolved key");
    // The seeded credential survived the rotation crash and is readable.
    assert_eq!(
        store
            .get("cred")
            .expect("credential readable after crash")
            .payload
            .expose(),
        b"secret",
        "the credential is intact after a crash at this cut"
    );
    // The audit chain still verifies under the stable audit key.
    assert_eq!(
        store.verify_audit_chain().expect("verify"),
        None,
        "audit chain intact after a crash at this cut"
    );
    if staging {
        use cortexkit_role_agent_data::Op;
        use credentials_core::store::agent_moves::fixtures;
        assert!(!store.github_app_present(fixtures::APP_ID).unwrap());
        let activate = fixtures::request(Op::Activate, fixtures::CUT, serde_json::json!({}));
        store.agent_move_finish_local(&activate).unwrap();
        assert!(store.github_app_present(fixtures::APP_ID).unwrap());
    }
    key_hex
}

#[test]
fn agent_move_staging_survives_each_rotation_crash_cut() {
    for (cut, key) in [
        ("stage", "k1"),
        ("rewrap", "k2"),
        ("promote", "k2"),
        ("double-heal-staged", "k2"),
    ] {
        let root = kill_at_cut_with_staging(cut, true);
        assert_eq!(
            assert_reopens_clean_with_staging(&root, true),
            rig_keys(&root)[key]
        );
    }
}

/// A genuinely wrong key (matching neither slot) must still fail closed at the
/// crash-safe resolve — "never bricks" must not have become "opens under anything".
fn assert_wrong_key_fails_closed(root: &Path) {
    let data_dir = root.join("data");
    let key_dir = root.join("secrets");
    let db_path = data_dir.join("store.db");
    let config = ResolverConfig {
        data_dir: data_dir.clone(),
        source: KeySource::OperatorPath {
            path: key_dir.join("master.key"),
        },
    };
    let descriptor = StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: db_path.to_string_lossy().into_owned(),
        },
    };
    let store = open_sqlite(&descriptor).expect("reopen");
    let _ = EncryptedStore::migrate(&store);
    // Use a stranger key_id (not the database's): no slot matches -> fail closed.
    let stranger = MasterKey::generate().unwrap().key_id();
    match resolver::resolve_for_db(&config, stranger) {
        Err(MasterKeyError::NoSlotMatchesDb { expected }) => assert_eq!(expected, stranger),
        other => panic!("a wrong key_id must fail closed, got {other:?}"),
    }
    // And the store's own open under a wrong key still fails closed (audit-key
    // decrypt KeyMismatch), independent of the slot logic.
    let wrong = MasterKey::generate().unwrap();
    match EncryptedStore::open(store, wrong) {
        Err(StoreOpError::Decrypt(_)) => {}
        other => panic!(
            "open under a wrong key must fail closed, got a non-decrypt result: {}",
            match other {
                Ok(_) => "Ok".into(),
                Err(e) => format!("{e:?}"),
            }
        ),
    }
}

/// Read the fingerprints the helper published for this rig.
///
/// Every rig generates fresh random keys, so "it reopened cleanly" is true of a
/// vault that was never rotated at all. Naming the expected key per cut is what
/// makes each test about the ROTATION rather than about opening a vault.
///
/// THIS READER PRODUCES A VERDICT, SO IT REFUSES A MALFORMED LINE RATHER THAN
/// SKIPPING ONE. The distinction is THALAMUS's and it is decided by what consumes the
/// output, not by what the input looks like: an analysis tool may skip a bad line and
/// keep describing, but a harness that CERTIFIES a result must refuse corrupt
/// evidence, because a skipped line silently shrinks the population it certifies over.
///
/// Refusing costs nothing here, and that is a fact about the helper rather than a
/// hope: every `record_key` call precedes the `park()` for its cut, and `park` writes
/// the readiness marker the parent waits for BEFORE sleeping. So the SIGKILL always
/// lands on a sleeping process with its writes complete, and a torn line is not a
/// state this rig can reach.
///
/// I previously wrote the opposite here -- "the helper can be SIGKILLed mid-write by
/// design" -- from the SHAPE of a crash-cut rig rather than from reading where the
/// kills land. It was wrong, and it argued for the weaker reader.
fn rig_keys(root: &Path) -> std::collections::HashMap<String, String> {
    let path = root.join("data").join("keys.txt");
    let text = std::fs::read_to_string(&path).expect("helper published its key fingerprints");
    text.lines()
        .filter(|line| !line.is_empty())
        .map(|line| {
            let (name, fingerprint) = line.split_once('=').unwrap_or_else(|| {
                panic!(
                    "{}: malformed fingerprint line {line:?}. The helper writes each line with \
                     one write_all and is killed only while parked, so this is a torn or \
                     interleaved append rather than a rotation that failed to record -- do not \
                     read it as the latter.",
                    path.display()
                )
            });
            (name.to_string(), fingerprint.to_string())
        })
        .collect()
}

/// Read one key-store slot's fingerprint, or `None` when the slot is empty.
fn slot_fingerprint(root: &Path, slot: KeySlot) -> Option<String> {
    let source = KeySource::OperatorPath {
        path: root.join("secrets").join("master.key"),
    };
    source
        .backend()
        .load_slot(&root.join("data"), slot)
        .expect("read key slot")
        .map(|key| key.key_id().to_hex())
}

#[test]
fn crash_after_stage_resolves_to_current_and_never_bricks() {
    let root = kill_at_cut("stage");
    // database still under the OLD key (k1): resolve must pick `current`.
    let resolved = assert_reopens_clean(&root);
    let keys = rig_keys(&root);
    assert_eq!(
        resolved, keys["k1"],
        "a crash after staging leaves the database under the OLD key, so resolve must \
         pick current=k1 — not merely open something"
    );
    assert_ne!(
        resolved, keys["k2"],
        "the staged key is not yet the database's"
    );
    // Resolving to k1 is also what a vault that was NEVER rotated would do, so assert
    // the on-disk fact that distinguishes them: the staged key really is in `next`.
    assert_eq!(
        slot_fingerprint(&root, KeySlot::Next).as_deref(),
        Some(keys["k2"].as_str()),
        "the crash happened AFTER staging, so k2 must be sitting in the next slot"
    );
    assert_wrong_key_fails_closed(&root);
}

#[test]
fn crash_after_rewrap_resolves_to_next_and_never_bricks() {
    let root = kill_at_cut("rewrap");
    // database rewrapped under the NEW key (k2), not promoted: resolve picks `next`.
    let resolved = assert_reopens_clean(&root);
    let keys = rig_keys(&root);
    assert_eq!(
        resolved, keys["k2"],
        "after the rewrap commits, the database is under the NEW key and resolve must \
         reach it through the unpromoted `next` slot — this is the cut that proves the \
         two-slot layout earns its existence"
    );
    assert_ne!(
        resolved, keys["k1"],
        "resolving to the old key here would mean the rewrap never happened"
    );
    // The slots say "rewrapped, not yet promoted": the database's key is still only
    // reachable through `next`, which is exactly the state promotion exists to end.
    assert_eq!(
        slot_fingerprint(&root, KeySlot::Current).as_deref(),
        Some(keys["k1"].as_str()),
        "current still holds the old key before promotion"
    );
    assert_eq!(
        slot_fingerprint(&root, KeySlot::Next).as_deref(),
        Some(keys["k2"].as_str()),
        "the database's key is reachable only via next at this cut"
    );
    assert_wrong_key_fails_closed(&root);
}

#[test]
fn crash_after_promote_resolves_to_current_and_never_bricks() {
    let root = kill_at_cut("promote");
    // promoted: current = new key, next cleared. resolve picks `current`.
    let resolved = assert_reopens_clean(&root);
    let keys = rig_keys(&root);
    assert_eq!(
        resolved, keys["k2"],
        "promotion completed, so the resolved key is the NEW one"
    );
    assert_ne!(
        resolved, keys["k1"],
        "the old key is no longer the database's"
    );
    // Resolving to k2 is true after the rewrap alone, so it cannot show promotion
    // happened. The slot layout can: promotion moves k2 into current and CLEARS next,
    // which is what stops the following rotation from overwriting the key the
    // database depends on.
    assert_eq!(
        slot_fingerprint(&root, KeySlot::Current).as_deref(),
        Some(keys["k2"].as_str()),
        "promotion moves the new key into current"
    );
    assert_eq!(
        slot_fingerprint(&root, KeySlot::Next),
        None,
        "promotion clears next, freeing it for the next rotation"
    );
    assert_wrong_key_fails_closed(&root);
}

#[test]
fn crash_during_a_resumed_second_rotation_never_bricks() {
    // The scheme's one hazard window: a second rotation that begins while a first is
    // still crashed post-rewrap/pre-promote. The helper reaches current=k1, next=k2,
    // db-under-k2, then runs the CLI's heal-before-stage (promoting k2->current, freeing
    // next) and stages k3, parking before the second rewrap. Without the heal, staging k3
    // would have clobbered next=k2 and this crash would brick (db=k2 matches neither
    // slot); with the heal, current=k2 matches the db and resolve is clean.
    let root = kill_at_cut("double-heal-staged");
    let resolved = assert_reopens_clean(&root);
    let keys = rig_keys(&root);
    assert_eq!(
        resolved, keys["k2"],
        "the heal promoted k2 to current before staging k3, so the database's key is \
         reachable; resolving to anything else means the heal did not run"
    );
    assert_ne!(
        resolved, keys["k3"],
        "k3 is merely staged — the database was never rewrapped under it"
    );
    assert_ne!(
        resolved, keys["k1"],
        "k1 was superseded by the first rotation"
    );
    // The heal is visible in the slots: k2 (the database's key) was promoted to
    // current, which is what freed next for k3. Without it, next would still hold k2
    // and staging k3 would have destroyed the only copy of the database's key.
    assert_eq!(
        slot_fingerprint(&root, KeySlot::Current).as_deref(),
        Some(keys["k2"].as_str()),
        "the heal promoted the database's key to current before the second stage"
    );
    assert_eq!(
        slot_fingerprint(&root, KeySlot::Next).as_deref(),
        Some(keys["k3"].as_str()),
        "the second rotation's key occupies next"
    );
    assert_wrong_key_fails_closed(&root);
}

/// The read-only usable-scan must read a vault the daemon can still open.
///
/// `ck auth usable` originally loaded `KeySlot::Current` directly instead of resolving
/// the slot the database names. At the rewrap cut the store is sealed under `Next`, so
/// every record came back UNREADABLE with a KeyMismatch on a vault that was serving
/// perfectly well -- the diagnostic accusing the store during the one window when an
/// operator is already anxious about a rotation, when the true reading is "healthy,
/// finish the promote".
///
/// Exercises the same two steps the command performs, against a store left mid-handover
/// by a real SIGKILL rather than a forged slot layout: read the fingerprint the store
/// records, resolve THAT slot, then scan. A test that resolved via `Current` would
/// reproduce the bug rather than catch it.
#[test]
fn the_usable_scan_reads_a_vault_left_mid_rotation() {
    use credentials_core::usable;

    let root = kill_at_cut("rewrap");
    let cfg = ResolverConfig {
        data_dir: root.join("data"),
        source: KeySource::OperatorPath {
            path: root.join("secrets").join("master.key"),
        },
    };

    let conn = usable::open_store_read_only(&root.join("data").join("store.db"))
        .expect("open the mid-rotation store read-only");
    let db_key_id =
        usable::read_db_key_id_read_only(&conn).expect("the store records its key fingerprint");
    let key = resolver::resolve_for_db(&cfg, db_key_id)
        .expect("the key is reachable through the unpromoted `next` slot");

    let rows = usable::scan(&conn, &key).expect("scan the mid-rotation store");

    // The specific old failure, named so a regression cannot hide behind a generic
    // error: every record came back Unreadable.
    assert!(
        !rows
            .iter()
            .any(|r| matches!(r.usability, usable::Usability::Unreadable { .. })),
        "a record sealed under the unpromoted `next` slot is readable -- reporting it \
         unreadable blames the store for a resolvable rotation state: {rows:?}"
    );
    // POSITIVE ARM: an empty report would satisfy the assertion above. The scan must
    // actually decrypt the record the helper wrote.
    assert_eq!(
        rows.len(),
        1,
        "the scan must decrypt and report the record, not merely avoid the error: {rows:?}"
    );
}
