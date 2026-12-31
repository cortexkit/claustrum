//! The key for everyday permissions: how it is kept, when it ends, and the two ways in
//! which the first key signs for it.

use super::*;
use crate::store::{migrate_through_for_test, migration_10_tests::every_table_row};
use crate::test_support::fleet_records::grant;
use cingulate_grant::GrantInput;
use cortexkit_fleet_records::{signing_input, Record, Signer};
use cortexkit_store::SqliteStore;

/// Not a secret: only tests use this key.
const TAP_SCALAR: [u8; 32] = [0x44; 32];
const SENTENCE: &str = " From then on, everyday permissions need only a press.";

fn tap_key() -> NewApproverKey {
    NewApproverKey::from_scalar_for_test(&TAP_SCALAR)
}

fn snapshot(listed: Option<&[u8]>) -> DeviceSnapshot {
    DeviceSnapshot {
        devices: Vec::new(),
        own_apps: Vec::new(),
        self_app: listed.map(|key| LocalDeviceObservation {
            approval_key_fingerprint: fingerprint(key),
            fleet_since_ms: 10,
        }),
        removed_from_account: false,
        left_out: Default::default(),
    }
}

impl Rig {
    fn with_tap_key(name: &str) -> (Self, Vec<u8>) {
        let rig = Self::new(name);
        let tap = rig.store.keep_approver_tap_key(MACHINE, tap_key()).unwrap();
        (rig, tap)
    }

    fn tap(&self) -> Option<Vec<u8>> {
        let held = self.store.approver_tap_key(MACHINE).unwrap();
        held.map(|key| key.public_key)
    }

    fn tap_audit(&self) -> Vec<(String, Option<String>)> {
        let rows = self.store.read_audit(None).unwrap();
        rows.into_iter()
            .filter(|row| row.op.starts_with("approver_tap"))
            .map(|row| {
                assert_eq!(row.actor, "operator_app:alfonso-desktop");
                assert!(row.credential_id.is_none());
                (row.op, row.payload_hash)
            })
            .collect()
    }

    fn statement(&self, tap: &[u8]) -> Vec<u8> {
        tap_key_statement(&self.fingerprint, tap)
    }

    /// Connected Devices' answer to a read of its keys reaches the vault.
    fn observe(&self, listed: Option<&[u8]>) {
        self.store
            .reconcile_fleet_devices(Some(&snapshot(listed)), 20)
            .unwrap();
    }
}

fn alone(statement: Vec<u8>) -> ApproverText {
    ApproverText {
        input: statement.clone(),
        statements: vec![statement],
        ..ApproverText::default()
    }
}

fn beside(text: ApproverText, statement: Vec<u8>) -> ApproverText {
    ApproverText {
        tap_statement: Some(statement),
        ..text
    }
}

fn verifies(input: &[u8], signature: &[u8], public_key: &[u8]) -> bool {
    crate::agent_secret::verify_approval_signature(input, signature, public_key).is_ok()
}

// ---- keeping it --------------------------------------------------------------------------

#[test]
fn approver_tap_key_is_made_once_without_a_first_key_and_audited() {
    let root = TestTempDir::new("approver-tap-once");
    let path = root.canonicalize().unwrap().join("store.db");
    let sqlite = crate::test_support::open_ready_sqlite(&descriptor(&path)).unwrap();
    EncryptedStore::migrate_with_key(&sqlite, &master()).unwrap();
    let store = EncryptedStore::open(sqlite, master()).unwrap();
    assert_eq!(store.approver_tap_key(MACHINE).unwrap(), None);
    let tap = store.keep_approver_tap_key(MACHINE, tap_key()).unwrap();
    let again = store
        .keep_approver_tap_key(MACHINE, NewApproverKey::generate().unwrap())
        .unwrap();
    assert_eq!(again, tap);
    assert_eq!(store.approver_tap_key(OTHER_MACHINE).unwrap(), None);
    // It isn't the first key, and nothing says that it is.
    assert_eq!(store.approver_key(MACHINE).unwrap(), None);
    assert_eq!(store.fleet_desktop_key().unwrap(), None);

    // Without a registered first key there is nothing to prove yet.
    let held = store.approver_tap_key(MACHINE).unwrap().unwrap();
    assert_eq!((held.public_key, held.registration), (tap.clone(), None));

    // The desktop app registers a first key that it keeps itself. The second one stays, and
    // proves itself for exactly that key.
    let own = public_half(&NewApproverKey::from_scalar_for_test(&[0x33; 32]).0);
    list(&store, &own);
    let held = store.approver_tap_key(MACHINE).unwrap().unwrap();
    assert_eq!(held.public_key, tap);
    let registration = held.registration.clone().unwrap();
    assert_eq!(
        registration.statement,
        tap_key_statement(&fingerprint(&own), &tap)
    );
    assert!(verifies(
        &registration.statement,
        &registration.signature,
        &tap
    ));
    // The same bytes each time, and no audit row: see the operations below.
    assert_eq!(store.approver_tap_key(MACHINE).unwrap(), Some(held));

    store.delete_approver_tap_key().unwrap();
    store.delete_approver_tap_key().unwrap();
    assert_eq!(store.approver_tap_key(MACHINE).unwrap(), None);
    assert_eq!(store.fleet_desktop_key().unwrap(), Some(own));
    assert!(store.approver_key_withdrawals().unwrap().is_empty());
    let ops: Vec<_> = store
        .read_audit(None)
        .unwrap()
        .into_iter()
        .filter(|row| row.op.starts_with("approver_"))
        .map(|row| (row.op, row.payload_hash.unwrap()))
        .collect();
    assert_eq!(
        ops,
        [
            ("approver_tap_key_create".to_owned(), fingerprint(&tap)),
            ("approver_tap_key_delete".to_owned(), fingerprint(&tap)),
        ]
    );
}

#[test]
fn approver_tap_key_ends_with_the_first_key_in_every_way() {
    let other = public_half(&NewApproverKey::from_scalar_for_test(&[0x33; 32]).0);
    let change = |rig: &Rig, change: DesktopKeyChange<'_>, listed: Option<&[u8]>| {
        assert!(rig
            .store
            .with_fleet_record_transaction(|tx| tx.change_desktop_key(
                change,
                &snapshot(listed),
                || 20
            ))
            .unwrap());
    };
    let damage = |rig: &Rig| {
        let sql = "UPDATE approver_key SET envelope = x'00' WHERE purpose = 'check'";
        rig.store
            .with_raw_conn(|conn| conn.execute(sql, []))
            .unwrap();
    };
    for way in [
        "the first key is deleted",
        "the desktop key is removed",
        "the desktop key is replaced",
        "connected devices lists another key",
        "connected devices lists no key",
        "a damaged first key is replaced",
        "a damaged first key is dropped by a rotation",
    ] {
        let (mut rig, tap) = Rig::with_tap_key(&format!("approver-tap-{}", way.replace(' ', "-")));
        match way {
            "the first key is deleted" => rig.store.delete_approver_key(20).unwrap(),
            "the desktop key is removed" => {
                change(&rig, DesktopKeyChange::Remove, Some(&rig.public_key));
            }
            "the desktop key is replaced" => {
                change(&rig, DesktopKeyChange::Register(&other), Some(&other));
            }
            "connected devices lists another key" => rig.observe(Some(&other)),
            "connected devices lists no key" => rig.observe(None),
            "a damaged first key is replaced" => {
                damage(&rig);
                let new = NewApproverKey::generate().unwrap();
                rig.store.keep_approver_key(MACHINE, new).unwrap();
            }
            _ => {
                damage(&rig);
                rig.store
                    .rotate_master_key(MasterKey::from_bytes([62; 32]))
                    .unwrap();
            }
        }
        assert_eq!(rig.tap(), None, "{way}");
        let rows: i64 = rig
            .store
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT count(*) FROM approver_key WHERE purpose = 'tap'",
                    [],
                    |row| row.get(0),
                )
            })
            .unwrap();
        assert_eq!(rows, 0, "{way}");
        assert_eq!(
            rig.tap_audit().last(),
            Some(&("approver_tap_key_delete".into(), Some(fingerprint(&tap)))),
            "{way}"
        );
    }
}

#[test]
fn approver_tap_key_and_the_first_key_end_in_one_transaction() {
    for (cut, ends) in [
        ("approver_tap_key_delete", true),
        ("approver_key_delete", true),
        ("fleet_desktop_key_remove", false),
    ] {
        let (rig, tap) = Rig::with_tap_key(&format!("approver-tap-atomic-{cut}"));
        let trigger = format!(
            "CREATE TRIGGER cut AFTER INSERT ON audit_log WHEN NEW.op = '{cut}' \
             BEGIN SELECT RAISE(FAIL, 'cut'); END;"
        );
        rusqlite::Connection::open(&rig.path)
            .unwrap()
            .execute_batch(&trigger)
            .unwrap();
        let failed = if ends {
            rig.store.delete_approver_key(20).is_err()
        } else {
            let listed = snapshot(Some(&rig.public_key));
            rig.store
                .with_fleet_record_transaction(|tx| {
                    tx.change_desktop_key(DesktopKeyChange::Remove, &listed, || 20)
                })
                .is_err()
        };
        assert!(failed, "{cut}");
        assert_eq!(rig.tap(), Some(tap), "{cut}");
        assert!(rig.store.approver_key(MACHINE).unwrap().unwrap().registered);
    }
}

#[test]
fn approver_tap_key_stays_while_its_first_key_does() {
    let (rig, tap) = Rig::with_tap_key("approver-tap-stays");
    // The same key read and registered again.
    rig.observe(Some(&rig.public_key));
    list(&rig.store, &rig.public_key);
    let again = NewApproverKey::generate().unwrap();
    rig.store.keep_approver_key(MACHINE, again).unwrap();
    assert_eq!(rig.tap(), Some(tap));

    // The desktop app now keeps the first key itself and gets a new second one. Only then
    // does it ask the vault to delete the first key it no longer uses.
    let own = public_half(&NewApproverKey::from_scalar_for_test(&[0x33; 32]).0);
    list(&rig.store, &own);
    assert_eq!(rig.tap(), None);
    let new = rig
        .store
        .keep_approver_tap_key(MACHINE, NewApproverKey::generate().unwrap())
        .unwrap();
    rig.store.delete_approver_key(20).unwrap();
    assert_eq!(rig.store.approver_key(MACHINE).unwrap(), None);
    assert_eq!(rig.tap(), Some(new));
}

#[test]
fn approver_tap_key_is_sealed_rotated_and_gone_after_a_restore() {
    let (mut rig, tap) = Rig::with_tap_key("approver-tap-rotation");
    let rows = |store: &EncryptedStore| {
        store
            .with_raw_conn(|conn| {
                conn.prepare("SELECT purpose, envelope FROM approver_key ORDER BY purpose")?
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect::<rusqlite::Result<Vec<(String, Vec<u8>)>>>()
            })
            .unwrap()
    };
    let before = rows(&rig.store);
    assert_eq!(before.len(), 2);
    assert!(!before[1].1.windows(32).any(|window| window == TAP_SCALAR));
    rig.store
        .rotate_master_key(MasterKey::from_bytes([62; 32]))
        .unwrap();
    assert_ne!(rows(&rig.store)[1].1, before[1].1);
    assert_eq!(rig.tap(), Some(tap));

    // One key in the other one's row opens as neither.
    rig.store
        .with_raw_conn(|conn| {
            conn.execute_batch(
                "CREATE TEMP TABLE kept AS SELECT * FROM approver_key;
                 UPDATE approver_key SET (public_key, envelope) =
                    (SELECT public_key, envelope FROM kept WHERE kept.purpose != approver_key.purpose);",
            )
        })
        .unwrap();
    assert_eq!(rig.store.approver_key(MACHINE).unwrap(), None);
    assert_eq!(rig.tap(), None);

    // Also where the first key isn't in the vault.
    for first in [true, false] {
        let (rig, _) = Rig::with_tap_key(&format!("approver-tap-restore-{first}"));
        if !first {
            let sql = "DELETE FROM approver_key WHERE purpose = 'check'";
            rig.store
                .with_raw_conn(|conn| conn.execute(sql, []))
                .unwrap();
        }
        let recovery = crate::recovery::RecoveryKey::new([0x43; 32]);
        let data = rig.path.parent().unwrap().to_owned();
        rig.store.publish_recovery_wrap(&data, &recovery).unwrap();
        let Rig {
            _root, path, store, ..
        } = rig;
        drop(store);
        let (restored, _, _) =
            crate::recovery::recover::RecoveryPreflight::open(&descriptor(&path))
                .unwrap()
                .authenticate(recovery)
                .unwrap()
                .commit()
                .unwrap();
        for machine in [MACHINE, OTHER_MACHINE] {
            assert_eq!(restored.approver_tap_key(machine).unwrap(), None);
        }
        assert!(rows(&restored).is_empty());
    }
}

/// Everything that names, lists or moves what the vault holds.
#[test]
fn approver_tap_key_shows_in_no_inventory_and_no_other_table() {
    let (rig, tap) = Rig::with_tap_key("approver-tap-inventory");
    assert!(rig.store.list_meta().unwrap().is_empty());
    let sealed: Vec<u8> = rig
        .store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT envelope FROM approver_key WHERE purpose = 'tap'",
                [],
                |row| row.get(0),
            )
        })
        .unwrap();
    let mut holding = Vec::new();
    for (table, rows) in every_table_row(&rig.store.store) {
        let mut cells = rows.into_iter().flatten();
        if cells.any(|cell| match cell {
            rusqlite::types::Value::Blob(bytes) => {
                bytes == sealed || bytes == tap || bytes.windows(32).any(|part| part == TAP_SCALAR)
            }
            _ => false,
        }) {
            holding.push(table);
        }
    }
    assert_eq!(holding, ["approver_key"]);
}

#[test]
fn approver_migration_90_keeps_the_first_key_and_a_second_run_changes_nothing() {
    let root = TestTempDir::new("approver-migration-90");
    let path = root.canonicalize().unwrap().join("store.db");
    let sqlite = open_sqlite(&descriptor(&path)).unwrap();
    migrate_through_for_test(&sqlite, 89).unwrap();
    let store = EncryptedStore::open(sqlite, master()).unwrap();
    let key = NewApproverKey::from_scalar_for_test(&SCALAR);
    let public_key = public_half(&key.0);
    let (key_id, envelope) = seal(&master(), Purpose::Check, MACHINE, &key.0).unwrap();
    // As the release with schema 89 wrote them.
    store
        .fenced_write(|tx| {
            tx.execute(
                "INSERT INTO approver_key (singleton, machine_id, public_key, key_id, envelope)
                 VALUES (1, ?1, ?2, ?3, ?4)",
                params![MACHINE, public_key, key_id, envelope],
            )?;
            tx.execute(
                "INSERT INTO approver_key_withdrawals VALUES (?1)",
                ["ab".repeat(32)],
            )?;
            append_audit_tx(
                tx,
                &store.audit_key,
                &audit_record(AuditOp::ApproverKeyCreate, fingerprint(&public_key)),
            )
        })
        .unwrap();
    list(&store, &public_key);
    let mut before = every_table_row(&store.store);
    assert_eq!(before.remove("approver_key").unwrap().len(), 1);
    drop(store);

    let contents = |sqlite: &SqliteStore| {
        let schema = sqlite
            .with_conn(|conn| {
                conn.prepare(
                    "SELECT coalesce(sql, name) FROM sqlite_schema UNION ALL
                     SELECT 'version ' || version FROM cortexkit_schema_version ORDER BY 1",
                )?
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap();
        (schema, every_table_row(sqlite))
    };
    let mut migrated = Vec::new();
    for _ in 0..2 {
        let sqlite = open_sqlite(&descriptor(&path)).unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &master()).unwrap();
        migrated.push(contents(&sqlite));
    }
    assert!(
        migrated[0] == migrated[1],
        "the second run changed something"
    );
    let mut after = migrated.remove(0).1;
    use rusqlite::types::Value::{Blob, Text};
    assert_eq!(
        after.remove("approver_key").unwrap(),
        [vec![
            Text("check".into()),
            Text(MACHINE.into()),
            Blob(public_key.clone()),
            Text(key_id),
            Blob(envelope),
        ]]
    );
    // Later migrations add these empty tables.
    for table in [
        "agent_secret_rules",
        "fleet_guard_question",
        "fleet_guard_state",
        "fleet_pending_shown_revokes",
        "fleet_record_arrivals",
        "fleet_retained_signed_returns",
        "fleet_secret_covered",
        "fleet_waiting_containers",
        "login_moves",
        "recovery_lock",
        "replacement_ledger",
        "replacement_sign_in_fence",
        "replacement_token_fence",
        "restore_receipts",
        "secret_edit_initialization",
        "secret_edit_receipts",
        "secret_program_open_starts",
        "secret_program_places",
        "secret_program_spent_starts",
        "secret_switch_card_withdrawals",
        "sync_secret_continuations",
        "sync_secret_replacement_waits",
        "terminal_history_outbox",
    ] {
        assert_eq!(after.remove(table), Some(vec![]));
    }
    assert_eq!(after, before);

    let sqlite = open_sqlite(&descriptor(&path)).unwrap();
    let store = EncryptedStore::open(sqlite, master()).unwrap();
    let held = store.approver_key(MACHINE).unwrap().unwrap();
    assert!(held.registered);
    assert_eq!(held.public_key, public_key);
    assert_eq!(store.approver_tap_key(MACHINE).unwrap(), None);
    store.keep_approver_tap_key(MACHINE, tap_key()).unwrap();
    assert_eq!(store.approver_key(MACHINE).unwrap(), Some(held));
    assert_eq!(store.verify_audit_chain().unwrap(), None);
}

// ---- the first key signs for it ----------------------------------------------------------

#[test]
fn approver_tap_statement_is_signed_alone_for_the_two_held_keys_only() {
    let (rig, tap) = Rig::with_tap_key("approver-tap-statement");
    let statement = rig.statement(&tap);
    // Written out, as Connected Devices reads it.
    assert_eq!(
        String::from_utf8(statement.clone()).unwrap(),
        format!(
            r#"{{"approval_key_fingerprint":"{}","tap_public_key_b64url":"{}","v":"ck-tap-key/v1"}}"#,
            rig.fingerprint,
            base64::Engine::encode(&base64::prelude::BASE64_URL_SAFE_NO_PAD, &tap)
        )
    );
    let text = rig.read(&alone(statement.clone())).unwrap();
    assert_eq!(
        text.question(),
        "From now on, everyday permissions need only a press, without this check."
    );
    let signed = rig
        .store
        .sign_approver_text(MACHINE, text)
        .unwrap()
        .unwrap();
    assert!(verifies(&statement, &signed.input, &rig.public_key));
    assert_eq!(signed.tap_statement, None);
    let digest = Some(fingerprint(&statement));
    assert_eq!(
        rig.audit().last(),
        Some(&("approver_key_sign".into(), digest))
    );

    let foreign = public_half(&NewApproverKey::from_scalar_for_test(&[0x33; 32]).0);
    let mut spaced = statement.clone();
    spaced.push(b' ');
    let mut more: Value = serde_json::from_slice(&statement).unwrap();
    more["extra"] = json!(1);
    let mut version: Value = serde_json::from_slice(&statement).unwrap();
    version["v"] = json!("ck-tap-key/v2");
    let refused = [
        ("a key the vault doesn't hold", rig.statement(&foreign)),
        (
            "the first key as the second",
            rig.statement(&rig.public_key),
        ),
        (
            "for another first key",
            tap_key_statement(&"cd".repeat(32), &tap),
        ),
        ("not the canonical bytes", spaced),
        ("another member", texts::jcs(&more)),
        ("another version", texts::jcs(&version)),
    ];
    let card = || texts::permission(&rig.fingerprint, texts::one_bot());
    for (why, wrong) in refused {
        rig.refuses_part(&alone(wrong.clone()), None, why);
        rig.refuses_part(&beside(card(), wrong), None, why);
    }
    let mut mismatched = alone(statement.clone());
    mismatched.statements = vec![b"{}".to_vec()];
    rig.refuses(&mismatched, "another statement than the input");
    let mut with_payload = alone(statement.clone());
    with_payload.payloads = Some(vec![b"{}".to_vec()]);
    rig.refuses(&with_payload, "a payload");
    rig.refuses(
        &beside(alone(statement.clone()), statement.clone()),
        "the statement twice",
    );

    // The key is gone, so nothing may be signed for it.
    rig.store.delete_approver_tap_key().unwrap();
    rig.refuses(&alone(statement.clone()), "no second key");
    rig.refuses(&beside(card(), statement), "no second key");
}

#[test]
fn approver_tap_statement_is_not_signed_when_its_key_changed_after_the_question() {
    let (rig, tap) = Rig::with_tap_key("approver-tap-changed");
    let statement = rig.statement(&tap);
    let card = texts::permission(&rig.fingerprint, texts::one_bot());
    for text in [
        alone(statement.clone()),
        beside(card.clone(), statement.clone()),
    ] {
        for replace in [false, true] {
            rig.store.keep_approver_tap_key(MACHINE, tap_key()).unwrap();
            let read = rig.read(&text).unwrap();
            let signed = rig.audit().len();
            rig.store.delete_approver_tap_key().unwrap();
            if replace {
                rig.store
                    .keep_approver_tap_key(MACHINE, NewApproverKey::generate().unwrap())
                    .unwrap();
            }
            assert_eq!(rig.store.sign_approver_text(MACHINE, read).unwrap(), None);
            assert_eq!(rig.audit().len(), signed);
            rig.store.delete_approver_tap_key().unwrap();
        }
    }
    // Without the statement the card doesn't depend on the second key.
    let read = rig.read(&card).unwrap();
    assert!(rig
        .store
        .sign_approver_text(MACHINE, read)
        .unwrap()
        .is_some());
}

#[test]
fn approver_tap_statement_and_a_card_are_signed_together_or_not_at_all() {
    let (rig, tap) = Rig::with_tap_key("approver-tap-both");
    let statement = rig.statement(&tap);
    let fp = &rig.fingerprint;
    let cards = [
        texts::permission(fp, texts::one_bot()),
        texts::permission(fp, texts::bots(39)),
        texts::card(fp, texts::six_grants(), None),
        texts::keys_and_connection(fp),
    ];
    for card in &cards {
        let before = rig.audit().len();
        let read = rig.read(&beside(card.clone(), statement.clone())).unwrap();
        let signed = rig
            .store
            .sign_approver_text(MACHINE, read)
            .unwrap()
            .unwrap();
        assert!(verifies(&card.input, &signed.input, &rig.public_key));
        let second = signed.tap_statement.expect("both signatures");
        assert!(verifies(&statement, &second, &rig.public_key));
        let hashes: Vec<_> = rig.audit().split_off(before);
        assert_eq!(
            hashes,
            [&card.input, &statement]
                .map(|text| ("approver_key_sign".to_owned(), Some(fingerprint(text))))
        );
    }

    // Either audit row can fail. Then neither signature leaves the vault, and no row stays.
    for signed_text in [&cards[0].input, &statement] {
        let conn = rusqlite::Connection::open(&rig.path).unwrap();
        conn.execute_batch(&format!(
            "CREATE TRIGGER cut AFTER INSERT ON audit_log WHEN NEW.payload_hash = '{}' \
             BEGIN SELECT RAISE(FAIL, 'cut'); END;",
            fingerprint(signed_text)
        ))
        .unwrap();
        let before = rig.audit().len();
        let read = rig
            .read(&beside(cards[0].clone(), statement.clone()))
            .unwrap();
        assert!(rig.store.sign_approver_text(MACHINE, read).is_err());
        assert_eq!(rig.audit().len(), before);
        conn.execute_batch("DROP TRIGGER cut").unwrap();
    }
}

#[test]
fn approver_tap_statement_goes_with_permission_records_only() {
    let (rig, tap) = Rig::with_tap_key("approver-tap-kinds");
    for (name, text) in texts::every_kind(&rig.fingerprint) {
        let is_card = name.starts_with("permission-") || name.starts_with("card-");
        let read = rig.read(&beside(text, rig.statement(&tap)));
        assert_eq!(read.is_ok(), is_card, "{name}");
    }
}

#[test]
fn approver_tap_sentence_always_ends_the_question_whole() {
    let (rig, tap) = Rig::with_tap_key("approver-tap-question");
    let fp = &rig.fingerprint;
    let with_tap = |text: ApproverText| beside(text, rig.statement(&tap));
    let name = |_: &str| Some("Cedar".to_owned());
    let ask = |text: ApproverText| {
        let read = rig.read_named(&with_tap(text), NOW as u64, &name);
        let question = read.unwrap().question().to_owned();
        assert!(question.ends_with(SENTENCE), "{question}");
        assert!(question.chars().count() <= 200, "{question}");
        question
    };

    // A short question only gets longer.
    let secret = texts::grant_of(vec![texts::secret_row(
        Holder::Agent {
            agent_id: AGENT.into(),
            workers: Some(false),
        },
        "api.hetzner.cloud",
    )]);
    assert_eq!(
        ask(texts::permission(fp, secret)),
        "Allow Cedar (agent …4444) to use the secret hetzner for api.hetzner.cloud until you \
         revoke it. From then on, everyday permissions need only a press."
    );
    let bot = ask(texts::permission(fp, texts::one_bot()));
    assert!(bot.contains(" Allowed: Change, Read"), "{bot}");

    // No text runs into the sentence.
    for (kind, text) in texts::every_kind(fp) {
        if kind.starts_with("permission-") || kind.starts_with("card-") {
            let question = ask(text);
            let before = question.strip_suffix(SENTENCE).unwrap();
            assert!(before.ends_with('.'), "{kind}: {question}");
        }
    }

    // A long card: 32 permissions with long names, for a Fonso and its workers.
    let long = (0..32)
        .map(|index| {
            let holder = Holder::Agent {
                agent_id: AGENT.into(),
                workers: Some(true),
            };
            let host = format!("{}-{index:02}.example.org", "long-name".repeat(5));
            texts::grant_of(vec![texts::secret_row(holder, &host)])
        })
        .collect();
    let question = ask(texts::card(fp, long, None));
    assert!(
        question.starts_with(
            "Allow Cedar (agent …4444) and its workers to use the secret hetzner for "
        ),
        "{question}"
    );
    assert!(
        question.ends_with(&format!(" until you revoke it, and 31 more.{SENTENCE}")),
        "{question}"
    );

    // Every card with the second key says so, and says at least what is allowed first.
    for (kind, text) in texts::every_kind(fp) {
        if kind.starts_with("permission-") || kind.starts_with("card-") {
            let question = ask(text);
            assert!(
                question.contains(" to use ") || question.contains(" keep using "),
                "{kind}: {question}"
            );
        }
    }
}

/// Connected Devices' own statements, with both keys that they name held here.
#[test]
fn approver_tap_statement_matches_connected_devices_samples() {
    let decode = |text: &Value| {
        base64::Engine::decode(
            &base64::prelude::BASE64_URL_SAFE_NO_PAD,
            text.as_str().unwrap(),
        )
        .unwrap()
    };
    let samples: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/callosum/tap-key-v1/cases.json"
    ))
    .unwrap();
    // The samples say that each private key is one byte, 32 times.
    let rig = Rig::with_scalar("approver-tap-samples", &[0x01; 32]);
    let second = NewApproverKey::from_scalar_for_test(&[0x71; 32]);
    let tap = rig.store.keep_approver_tap_key(MACHINE, second).unwrap();

    let statements = samples["statements"].as_array().unwrap();
    assert_eq!(statements.len(), 2);
    for sample in statements {
        // Also for a first key that isn't in the vault, such as Windows Hello's.
        let first = decode(&sample["first_public_key_b64url"]);
        let statement = decode(&sample["params"]["statement"]);
        assert_eq!(
            sample["statement_text"].as_str().unwrap().as_bytes(),
            statement
        );
        assert_eq!(decode(&sample["second_public_key_b64url"]), tap);
        assert_eq!(tap_key_statement(&fingerprint(&first), &tap), statement);
        assert!(verifies(
            &statement,
            &decode(&sample["params"]["signature"]),
            &first
        ));
        assert!(verifies(
            &statement,
            &decode(&sample["params"]["tap_key_signature"]),
            &tap
        ));
    }

    // This vault's own proof is for the same bytes.
    let own = decode(&statements[0]["params"]["statement"]);
    let held = rig.store.approver_tap_key(MACHINE).unwrap().unwrap();
    let registration = held.registration.unwrap();
    assert_eq!(registration.statement, own);
    assert!(verifies(&own, &registration.signature, &tap));
    assert_eq!(
        decode(&statements[0]["first_public_key_b64url"]),
        rig.public_key
    );
    let read = rig.read(&alone(own.clone())).unwrap();
    let signed = rig
        .store
        .sign_approver_text(MACHINE, read)
        .unwrap()
        .unwrap();
    assert!(verifies(&own, &signed.input, &rig.public_key));
    let card = texts::permission(&rig.fingerprint, texts::one_bot());
    assert!(rig.read(&beside(card, own.clone())).is_ok());

    let refused = [
        "replaced",
        "a_statement_that_is_not_canonical",
        "the_first_key_as_the_second",
        "other_approval_key",
    ];
    for name in refused {
        let case = samples["paired"].as_array().unwrap().iter();
        let case = case.clone().find(|case| case["name"] == name).unwrap();
        let statement = decode(&case["request"]["params"]["statement"]);
        assert_ne!(statement, own, "{name}");
        rig.refuses(&alone(statement), name);
    }
}

// ---- it signs everyday permissions -------------------------------------------------------

/// One permission of another module than the vault, as a card's answer names it.
fn tapped(tap: &[u8], change: impl FnOnce(&mut GrantInput), issued_at_ms: u64) -> TapText {
    let mut input = texts::one_connection();
    change(&mut input);
    let (record, payload) = grant(input, FLEET, issued_at_ms, issued_at_ms + 86_400_000);
    TapText {
        input: device_input(&record, tap),
        statement: record.canonical_bytes().unwrap(),
        payload,
    }
}

fn device_input(record: &Record, public_key: &[u8]) -> Vec<u8> {
    let signer = Signer::Device {
        fingerprint: fingerprint(public_key),
    };
    signing_input(record, &signer)
}

#[test]
fn approver_tap_sign_signs_one_everyday_permission_and_audits_it() {
    let (rig, tap) = Rig::with_tap_key("approver-tap-sign");
    let now = NOW as u64;
    let sign = |text: &TapText| {
        rig.store
            .sign_approver_tap_text(MACHINE, now, text)
            .unwrap()
    };
    let text = tapped(&tap, |_| {}, now);
    let signature = sign(&text).unwrap();
    assert!(verifies(&text.input, &signature, &tap));
    assert!(!verifies(&text.input, &signature, &rig.public_key));
    let row = (
        "approver_tap_signed".to_owned(),
        Some(fingerprint(&text.input)),
    );
    assert_eq!(rig.tap_audit().last(), Some(&row));

    // This computer's clock may be two minutes behind, and no more.
    assert!(sign(&tapped(&tap, |_| {}, now + 120_000)).is_ok());
    let audited = rig.tap_audit().len();
    let late = tapped(&tap, |_| {}, now + 120_001);
    assert_eq!(sign(&late), Err(TapRefusal::NotSignable));

    // Nothing the vault guards itself is everyday, also when the library says so.
    let own = tapped(&tap, |input| input.issuer = MODULE_ID.into(), now);
    assert_eq!(sign(&own), Err(TapRefusal::NotEveryday));
    assert_eq!(rig.tap_audit().len(), audited);
    // The library's answer decides the rest: websites are, also all public ones, and a bot
    // isn't, also beside a row that would be.
    let changed = |change: &dyn Fn(&mut GrantInput)| sign(&tapped(&tap, change, now));
    for sites in ["domain:x.test", "public"] {
        assert!(changed(&|input| input.rows = vec![texts::website_row(sites)]).is_ok());
    }
    let bot = texts::one_bot().rows.remove(0);
    let alone = changed(&|input| input.rows = vec![bot.clone()]);
    assert_eq!(alone, Err(TapRefusal::NotEveryday));
    let beside = changed(&|input| input.rows.push(bot.clone()));
    assert_eq!(beside, Err(TapRefusal::NotEveryday));

    // Without its audit row the signature doesn't leave the vault.
    let audited = rig.tap_audit().len();
    let conn = rusqlite::Connection::open(&rig.path).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER cut AFTER INSERT ON audit_log WHEN NEW.op = 'approver_tap_signed' \
         BEGIN SELECT RAISE(FAIL, 'cut'); END;",
    )
    .unwrap();
    assert!(rig
        .store
        .sign_approver_tap_text(MACHINE, now, &text)
        .is_err());
    conn.execute_batch("DROP TRIGGER cut").unwrap();
    assert_eq!(rig.tap_audit().len(), audited);

    let elsewhere = rig.store.sign_approver_tap_text(OTHER_MACHINE, now, &text);
    assert_eq!(elsewhere.unwrap(), Err(TapRefusal::KeyMissing));
    rig.store.delete_approver_key(20).unwrap();
    assert_eq!(sign(&text), Err(TapRefusal::KeyMissing));
}

#[test]
fn approver_tap_sign_refuses_everything_but_one_plain_permission() {
    let (rig, tap) = Rig::with_tap_key("approver-tap-refusals");
    let now = NOW as u64;
    let good = tapped(&tap, |_| {}, now);
    let refuses = |text: &TapText, why: &str| {
        let refused = rig.store.sign_approver_tap_text(MACHINE, now, text);
        assert_eq!(refused.unwrap(), Err(TapRefusal::NotSignable), "{why}");
    };
    let with_input = |input: Vec<u8>| TapText {
        input,
        ..good.clone()
    };
    let record = Record::decode(&good.statement).unwrap();

    refuses(
        &with_input(device_input(&record, &rig.public_key)),
        "the first key's fingerprint",
    );
    let mut spaced = good.input.clone();
    spaced.push(b' ');
    refuses(&with_input(spaced), "not the canonical input");
    let digest = fingerprint(&good.statement);
    refuses(
        &with_input(texts::list_text(&fingerprint(&tap), &[digest])),
        "a list",
    );
    refuses(&with_input(rig.statement(&tap)), "a second key's statement");
    let mut spaced = good.clone();
    spaced.statement.push(b' ');
    refuses(&spaced, "not the canonical record");
    let ends = NOW + 86_400_000;
    let other = tapped(&tap, |input| input.expires_at_ms = Some(ends), now);
    refuses(
        &TapText {
            payload: other.payload,
            ..good.clone()
        },
        "another record's payload",
    );
    let keep = tapped(&tap, |input| input.decision = Decision::KeepExisting, now);
    refuses(&keep, "another decision");

    // Each other kind of record, signed over as a device would.
    let digest = "11".repeat(32);
    let id = "22".repeat(16);
    for record in [
        json!({"kind":"fleet-deny/v1", "id":id, "fleet_id":FLEET, "issuer":"plexus",
            "computers":"fleet", "payload_digest":digest, "issued_at_ms":NOW}),
        json!({"kind":"fleet-deny-lift/v1", "id":id, "fleet_id":FLEET, "issuer":"plexus",
            "computers":"fleet", "lifts":[{"deny_id":id, "deny_digest":digest}],
            "issued_at_ms":NOW}),
        json!({"kind":"fleet-revoke/v1", "id":id, "fleet_id":FLEET, "issuer":"plexus",
            "computers":"fleet", "cancels":[{"grant_id":id}], "issued_at_ms":NOW}),
        json!({"kind":"fleet-setting/v1", "id":id, "fleet_id":FLEET, "issuer":"plexus",
            "subject":{"guard":"plexus", "key":"/example"}, "value_digest":digest,
            "supersedes":null, "generation":1, "issued_at_ms":NOW}),
    ] {
        let kind = record["kind"].clone();
        let statement = texts::jcs(&record);
        let record = Record::decode(&statement).unwrap();
        let text = TapText {
            input: device_input(&record, &tap),
            statement,
            payload: good.payload.clone(),
        };
        refuses(&text, kind.as_str().unwrap());
    }
    let audited = rig.tap_audit();
    assert!(audited.iter().all(|(op, _)| op != "approver_tap_signed"));
}
