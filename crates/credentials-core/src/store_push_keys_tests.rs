use super::super::taxonomy_tests::rig;
use super::*;
use crate::kem;
use crate::record::RecordIdentity;
use rusqlite::OptionalExtension;

const FIRST: &str = "kem:mac-push:1";
const SECOND: &str = "kem:mac-push:2";
const PHONE: [u8; FINGERPRINT_LEN] = [0x11; FINGERPRINT_LEN];

/// A sender key as vaults made it before roots existed.
fn rootless(store: &EncryptedStore, id: &str) -> VaultRecord {
    let pem = kem::generate_key().unwrap();
    let record = VaultRecord::new_static(CredentialKind::KemKey, "operator", pem.into(), None);
    store.create(id, &record).unwrap();
    record
}

fn ids(store: &EncryptedStore) -> Vec<String> {
    let keys = store.push_sender_keys().unwrap();
    keys.into_iter().map(|key| key.credential_id).collect()
}

fn rows(store: &EncryptedStore, sql: &str) -> Vec<String> {
    store
        .with_raw_conn(|conn| {
            let mut statement = conn.prepare(sql)?;
            let rows = statement.query_map([], |row| row.get(0))?;
            rows.collect()
        })
        .unwrap()
}

fn grants(store: &EncryptedStore) -> Vec<(String, String, GrantOperation)> {
    let grants = store.list_read_grants().unwrap();
    grants
        .into_iter()
        .map(|g| {
            assert_eq!(g.selector_kind, SelectorKind::Exact);
            let principal = format!("{}:{}", g.principal_kind, g.principal_id);
            (principal, g.selector, g.operation)
        })
        .collect()
}

fn sender_grants(id: &str) -> Vec<(String, String, GrantOperation)> {
    [GrantOperation::Read, GrantOperation::Seal]
        .map(|op| ("reserved:prefrontal".to_owned(), id.to_owned(), op))
        .to_vec()
}

fn fault(store: &EncryptedStore, trigger: &str) {
    store
        .with_raw_conn(|conn| {
            conn.execute_batch(&format!(
                "CREATE TRIGGER push_fault {trigger} BEGIN SELECT RAISE(ABORT, 'test fault'); END;"
            ))
        })
        .unwrap();
}

fn remove_fault(store: &EncryptedStore) {
    store
        .with_raw_conn(|conn| conn.execute_batch("DROP TRIGGER push_fault;"))
        .unwrap();
}

#[test]
fn push_next_makes_a_rooted_key_with_its_grants_and_never_a_third() {
    let (_root, store) = rig("push-next", 11);
    let first = store.push_sender_key_next().unwrap();
    assert!(first.created && first.key.has_secret());
    assert_eq!(first.key.credential_id, FIRST);
    assert_eq!(grants(&store), sender_grants(FIRST));

    let second = store.push_sender_key_next().unwrap();
    assert!(second.created && second.key.has_secret());
    assert_eq!(second.key.credential_id, SECOND);
    assert_ne!(first.key.key_id, second.key.key_id);

    // The sender asks again after a lost answer.
    for _ in 0..2 {
        let again = store.push_sender_key_next().unwrap();
        assert!(!again.created);
        assert_eq!(again.key.credential_id, SECOND);
        assert_eq!(again.key.key_id, second.key.key_id);
        assert_eq!(again.key.public_key, second.key.public_key);
    }
    assert_eq!(ids(&store), [SECOND, FIRST], "newest first");
    let mut expected = sender_grants(FIRST);
    expected.extend(sender_grants(SECOND));
    let mut held = grants(&store);
    held.sort_by(|a, b| (&a.1, a.2).cmp(&(&b.1, b.2)));
    assert_eq!(held, expected);
    let audit = rows(
        &store,
        "SELECT actor || ' ' || op || ' ' || credential_id FROM audit_log ORDER BY seq DESC LIMIT 3",
    );
    assert_eq!(
        audit,
        [
            "reserved:prefrontal grant_create grant:seal:reserved:prefrontal:exact|kem:mac-push:2",
            "reserved:prefrontal grant_create grant:read:reserved:prefrontal:exact|kem:mac-push:2",
            "reserved:prefrontal put kem:mac-push:2",
        ]
    );
}

#[test]
fn a_push_key_carries_the_time_its_row_was_made() {
    let (_root, store) = rig("push-created", 22);
    let next = store.push_sender_key_next().unwrap();
    let stored = "SELECT CAST(created_at_ms AS TEXT) FROM credentials";
    assert_eq!(rows(&store, stored), [next.key.created_at_ms.to_string()]);

    let set = |created: Option<i64>| {
        let sql = "UPDATE credentials SET created_at_ms = ?1, updated_at_ms = 900";
        store.with_raw_conn(|c| c.execute(sql, [created])).unwrap();
    };
    let listed = |store: &EncryptedStore| store.push_sender_keys().unwrap()[0].created_at_ms;
    set(Some(700));
    assert_eq!(listed(&store), 700);
    set(None);
    assert_eq!(
        listed(&store),
        900,
        "the last change of a row without a time"
    );
    set(Some(700));
    let replacement = new_kem_record(FIRST, "operator").unwrap();
    store
        .overwrite_unconditional_audited(FIRST, &replacement, AuditCtx::vault(AuditOp::Overwrite))
        .unwrap();
    assert_eq!(
        listed(&store),
        700,
        "a replaced key keeps the time of its row"
    );
}

#[test]
fn a_push_key_made_without_a_root_never_gets_one() {
    let (_root, mut store) = rig("push-rootless", 12);
    let old = rootless(&store, FIRST);
    let next = store.push_sender_key_next().unwrap();
    assert_eq!(next.key.credential_id, SECOND);
    let has_secret = |store: &EncryptedStore| -> Vec<(String, bool)> {
        let keys = store.push_sender_keys().unwrap();
        keys.into_iter()
            .map(|key| (key.credential_id.clone(), key.has_secret()))
            .collect()
    };
    let expected = [(SECOND.to_owned(), true), (FIRST.to_owned(), false)];
    assert_eq!(has_secret(&store), expected);

    // Storing the same key again with a root doesn't add it, on either write path.
    let mut rooted = old.clone();
    rooted.push_root = Some(SecretBytes::new(vec![9; ROOT_LEN]));
    store
        .overwrite_unconditional_audited(FIRST, &rooted, AuditCtx::vault(AuditOp::Overwrite))
        .unwrap();
    assert_eq!(has_secret(&store), expected);
    let hash = payload_hash(old.payload.expose());
    store.overwrite_cas(FIRST, &rooted, &hash).unwrap();
    assert_eq!(has_secret(&store), expected);

    store
        .set_identity_audited(
            FIRST,
            RecordIdentity::default(),
            AuditCtx::vault(AuditOp::SetIdentity),
        )
        .unwrap();
    store
        .rotate_master_key(MasterKey::from_bytes([13; 32]))
        .unwrap();
    assert_eq!(has_secret(&store), expected);
    assert_eq!(store.push_phone_secrets(&PHONE).unwrap().len(), 1);
}

#[test]
fn a_push_root_survives_every_rewrite_of_its_key_and_goes_with_a_replacement() {
    let (_root, mut store) = rig("push-rewrites", 14);
    store.push_sender_key_next().unwrap();
    let psk = |store: &EncryptedStore| {
        let mut secrets = store.push_phone_secrets(&PHONE).unwrap();
        assert_eq!(secrets.len(), 1);
        secrets.remove(0).psk
    };
    let before = psk(&store);
    let mut same = store.get(FIRST).unwrap();
    same.push_root = None;
    store
        .overwrite_unconditional_audited(FIRST, &same, AuditCtx::vault(AuditOp::Overwrite))
        .unwrap();
    assert_eq!(psk(&store), before, "the same key stored without its root");
    store
        .set_identity_audited(
            FIRST,
            RecordIdentity {
                org_name: Some("Acme".into()),
                ..Default::default()
            },
            AuditCtx::vault(AuditOp::SetIdentity),
        )
        .unwrap();
    assert_eq!(psk(&store), before, "identity edit");
    store
        .rotate_master_key(MasterKey::from_bytes([15; 32]))
        .unwrap();
    assert_eq!(psk(&store), before, "master key rotation");

    let replacement = new_kem_record(FIRST, "operator").unwrap();
    store
        .overwrite_unconditional_audited(FIRST, &replacement, AuditCtx::vault(AuditOp::Overwrite))
        .unwrap();
    assert_ne!(psk(&store), before, "a new key has its own root");
    assert_eq!(store.get(FIRST).unwrap().push_root, replacement.push_root);
}

#[test]
fn only_a_push_sender_key_can_be_stored_with_a_root() {
    let (_root, store) = rig("push-root-fence", 16);
    let mut record = new_kem_record(FIRST, "t").unwrap();
    for id in ["kem:recipient:1", "kem:mac-push:01", "kem:bus-seal:7"] {
        let refused = store.create(id, &record);
        assert!(
            matches!(refused, Err(StoreOpError::Encode(_))),
            "{id}: {refused:?}"
        );
    }
    record.push_root = Some(SecretBytes::new(vec![1; ROOT_LEN - 1]));
    assert!(store.create(FIRST, &record).is_err(), "31 bytes");
    record.push_root = Some(SecretBytes::new(vec![1; ROOT_LEN + 1]));
    assert!(store.create(FIRST, &record).is_err(), "33 bytes");
    let mut other_kind = VaultRecord::new_static(CredentialKind::Opaque, "t", b"x".to_vec(), None);
    other_kind.push_root = Some(SecretBytes::new(vec![1; ROOT_LEN]));
    assert!(store.create(FIRST, &other_kind).is_err(), "not a KEM key");
    record.push_root = Some(SecretBytes::new(vec![1; ROOT_LEN]));
    store.create(FIRST, &record).unwrap();
}

#[test]
fn a_failure_between_push_key_and_grants_leaves_neither() {
    let (_root, store) = rig("push-next-fault", 17);
    let audit = "SELECT CAST(COUNT(*) AS TEXT) FROM audit_log";
    let before = rows(&store, audit);
    for trigger in [
        "BEFORE INSERT ON read_grants WHEN NEW.operation = 'read'",
        "BEFORE INSERT ON read_grants WHEN NEW.operation = 'seal'",
        "BEFORE INSERT ON credentials",
    ] {
        fault(&store, trigger);
        assert!(store.push_sender_key_next().is_err(), "{trigger}");
        remove_fault(&store);
        assert_eq!(ids(&store), [""; 0], "{trigger}");
        assert_eq!(grants(&store), [], "{trigger}");
        assert_eq!(rows(&store, audit), before, "{trigger}");
    }
    assert_eq!(
        store.push_sender_key_next().unwrap().key.credential_id,
        FIRST
    );
}

#[test]
fn retiring_an_old_push_key_takes_its_root_and_every_grant_with_it() {
    let (_root, store) = rig("push-retire", 18);
    store.push_sender_key_next().unwrap();
    assert_eq!(
        store.push_sender_key_retire(FIRST).unwrap(),
        PushKeyRetirement::InUse,
        "the only key"
    );
    store.push_sender_key_next().unwrap();
    for (kind, principal, op) in [
        ("reserved", "callosum", GrantOperation::Read),
        ("enrolled", "bridge", GrantOperation::Seal),
    ] {
        store
            .create_read_grant_audited(
                kind,
                principal,
                SelectorKind::Exact,
                FIRST,
                op,
                AuditCtx::vault(AuditOp::GrantCreate),
            )
            .unwrap();
    }
    assert_eq!(
        store.push_sender_key_retire(SECOND).unwrap(),
        PushKeyRetirement::InUse
    );
    assert_eq!(ids(&store), [SECOND, FIRST]);
    assert_eq!(grants(&store).len(), 6);

    fault(
        &store,
        "BEFORE DELETE ON read_grants WHEN OLD.operation = 'seal'",
    );
    assert!(store.push_sender_key_retire(FIRST).is_err());
    remove_fault(&store);
    assert_eq!(ids(&store), [SECOND, FIRST], "nothing half removed");
    assert_eq!(grants(&store).len(), 6);

    assert_eq!(
        store.push_sender_key_retire(FIRST).unwrap(),
        PushKeyRetirement::Retired
    );
    assert_eq!(ids(&store), [SECOND]);
    assert_eq!(grants(&store), sender_grants(SECOND));
    assert_eq!(store.push_phone_secrets(&PHONE).unwrap().len(), 1);
    let gone: Option<i64> = store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT 1 FROM credentials WHERE credential_id = ?1",
                [FIRST],
                |row| row.get(0),
            )
            .optional()
        })
        .unwrap();
    assert_eq!(gone, None);
    let ops = rows(
        &store,
        "SELECT op FROM audit_log WHERE actor = 'reserved:prefrontal' ORDER BY seq DESC LIMIT 5",
    );
    assert_eq!(ops.iter().filter(|op| *op == "grant_revoke").count(), 4);
    assert_eq!(ops.last().unwrap(), "remove");
    assert_eq!(
        store.push_sender_key_retire(FIRST).unwrap(),
        PushKeyRetirement::Absent
    );
}

#[test]
fn retire_touches_no_other_key_and_numbers_are_never_used_again() {
    let (_root, store) = rig("push-retire-other", 19);
    for id in ["kem:recipient:1", "kem:mac-push:old"] {
        rootless(&store, id);
        assert_eq!(
            store.push_sender_key_retire(id).unwrap(),
            PushKeyRetirement::Absent
        );
        store.get(id).unwrap();
    }
    assert_eq!(ids(&store), [""; 0]);
    store.push_sender_key_next().unwrap();
    store.push_sender_key_next().unwrap();
    // The newest key is gone, by an operator. Its number stays used.
    store
        .remove_audited(SECOND, AuditCtx::vault(AuditOp::Remove))
        .unwrap();
    let third = store.push_sender_key_next().unwrap();
    assert_eq!(third.key.credential_id, "kem:mac-push:3");
}

#[test]
fn a_retired_or_damaged_push_key_is_left_out_and_the_others_keep_working() {
    let (_root, store) = rig("push-damaged", 20);
    for n in 1..=9 {
        store
            .create(
                &format!("{SENDER_KEY_PREFIX}{n}"),
                &new_kem_record(&format!("{SENDER_KEY_PREFIX}{n}"), "t").unwrap(),
            )
            .unwrap();
    }
    let tenth = store.create(
        "kem:mac-push:10",
        &new_kem_record("kem:mac-push:10", "t").unwrap(),
    );
    tenth.unwrap();
    store
        .retire_and_revoke_all_audited("kem:mac-push:9", AuditCtx::vault(AuditOp::Invalidate))
        .unwrap();
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE credentials SET envelope = X'00' WHERE credential_id = 'kem:mac-push:8'",
                [],
            )
        })
        .unwrap();
    let ids = ids(&store);
    assert_eq!(
        ids.first().unwrap(),
        "kem:mac-push:10",
        "by number, not by text"
    );
    assert_eq!(ids.len(), 8);
    assert_eq!(store.push_phone_secrets(&PHONE).unwrap().len(), 8);
}

#[test]
fn each_phone_gets_its_own_push_secret_and_no_debug_or_audit_row_shows_it() {
    let (_root, store) = rig("push-phones", 21);
    let next = store.push_sender_key_next().unwrap();
    let record = store.get(FIRST).unwrap();
    let root = record.push_root.as_ref().unwrap();
    let other: [u8; FINGERPRINT_LEN] = [0x22; FINGERPRINT_LEN];
    let mine = store.push_phone_secrets(&PHONE).unwrap();
    let theirs = store.push_phone_secrets(&other).unwrap();
    assert_eq!(mine[0].key_id, next.key.key_id);
    assert_eq!(mine[0].psk, derive_phone_secret(root, &PHONE).unwrap().psk);
    assert_eq!(
        theirs[0].psk,
        derive_phone_secret(root, &other).unwrap().psk
    );
    assert_ne!(mine[0].psk, theirs[0].psk);

    let shown = format!(
        "{next:?} {record:?} {mine:?} {:?}",
        store.push_sender_keys()
    );
    let everything = rows(
        &store,
        "SELECT COALESCE(credential_id,'') || COALESCE(payload_hash,'') || actor FROM audit_log \
         UNION ALL SELECT credential_id || COALESCE(detail,'') FROM auth_events",
    )
    .join(" ");
    for secret in [root.expose().as_slice(), mine[0].psk.expose().as_slice()] {
        let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
        let list = secret
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        for text in [&shown, &everything] {
            assert!(!text.contains(&hex) && !text.contains(&list));
        }
    }
}
