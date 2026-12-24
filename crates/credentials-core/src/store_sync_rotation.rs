//! Re-seal owned sync items and retained lists during master-key rotation.

use super::*;

pub(in crate::store) fn rotate_sync_values_tx(
    tx: &rusqlite::Transaction<'_>,
    old_key: &MasterKey,
    new_key: &MasterKey,
) -> rusqlite::Result<()> {
    if !sync_schema_present(tx)? {
        return Ok(());
    }
    let owned = {
        let mut stmt = tx.prepare("SELECT item_id, domain, name, version, envelope FROM sync_owned_items WHERE corrupt = 0")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                get_sql_uint::<u64>(row, 3)?,
                row.get::<_, Vec<u8>>(4)?,
            ))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    for (item_id, domain, name, version, blob) in owned {
        let binding = RecordBinding {
            credential_id: &owned_binding_id(&item_id, &domain, &name),
            record_version: version,
        };
        let rotated = reseal_sync_value(old_key, new_key, &binding, &blob)?;
        tx.execute(
            "UPDATE sync_owned_items SET envelope = COALESCE(?2, envelope), corrupt = (?2 IS NULL) WHERE item_id = ?1",
            rusqlite::params![item_id, rotated],
        )?;
        if rotated.is_none() {
            // Sharing can be off during rotation, so there may be no writer
            // attempt to discover the unreadable value for a recipient yet.
            set_active_once(tx, "", "", "own_item_unreadable")?;
        }
    }
    let retained = {
        let mut stmt = tx.prepare(
            "SELECT fingerprint, stream_key, envelope FROM sync_retained_lists WHERE corrupt = 0",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    for (fingerprint, stream_key, blob) in retained {
        let binding = RecordBinding {
            credential_id: &retained_binding_id(&fingerprint),
            record_version: 1,
        };
        let rotated = reseal_sync_value(old_key, new_key, &binding, &blob)?;
        tx.execute(
            "UPDATE sync_retained_lists SET envelope = COALESCE(?3, envelope), corrupt = (?3 IS NULL)
             WHERE fingerprint = ?1 AND stream_key = ?2",
            rusqlite::params![fingerprint, stream_key, rotated],
        )?;
        if rotated.is_none() {
            // An unreadable list is not a deletion. Drop this writer's live
            // item references, but leave the serving rows and their
            // sync_name_backing entries intact.
            tx.execute(
                "DELETE FROM sync_live_peer_refs WHERE item_id IN (
                    SELECT item_id FROM sync_item_writers WHERE fingerprint = ?1
                 )",
                [&fingerprint],
            )?;
            set_active_once(tx, &fingerprint, &stream_key, "retained_unreadable")?;
        }
    }
    Ok(())
}

fn reseal_sync_value(
    old_key: &MasterKey,
    new_key: &MasterKey,
    binding: &RecordBinding<'_>,
    blob: &[u8],
) -> rusqlite::Result<Option<Vec<u8>>> {
    let Ok(value) = envelope::open(old_key, blob, binding) else {
        return Ok(None);
    };
    envelope::seal(new_key, &value, binding)
        .map(Some)
        .map_err(|_| rusqlite_err("sync value re-seal failed"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{
        sync_local::tests::{item_meta, item_value, stop_audit},
        taxonomy_tests::{api_record, rig},
    };
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use rusqlite::params;
    use serde_json::{json, Value};

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const HERE: &str = "cccccccccccccccccccccccccccccccc";
    const X: &str = "11111111111111111111111111111111";
    const Y: &str = "22222222222222222222222222222222";
    const Z: &str = "33333333333333333333333333333333";
    const SHARED: &str = "apikey:rotation-shared";
    const ALONE: &str = "apikey:rotation-alone";

    fn credential(item: &str, owner: &str, id: &str, version: u64, payload: &[u8]) -> Value {
        json!({"item_id":item,"owner":owner,"name":{"domain":"credential","id":id},
            "version":version,"created_at_ms":1,"value":{"kind":"api_key",
                "payload":STANDARD.encode(payload),"provider_ids":[]}})
    }

    fn receive(
        store: &EncryptedStore,
        writer: &str,
        generation: u64,
        items: &[Value],
    ) -> SyncApplyOutcome {
        let list = json!({"kind":"list","generation":generation.to_string(),"items":items,"notes":[],
            "for_you":{"floor":"0","held":[],"deleted":[],"notes_done":[],"regressed":[]}});
        store
            .apply_verified_sync_list(
                &SyncReadContext {
                    fingerprint: writer,
                    stream_key: "pair",
                    writer_box: writer,
                    own_box: HERE,
                    generation,
                },
                &serde_json::to_vec(&list).unwrap(),
            )
            .unwrap()
    }

    fn condition(store: &EncryptedStore, writer: &str, reason: &str) -> Option<(i64, bool)> {
        store.with_raw_conn(|conn| conn.query_row(
            "SELECT count, active FROM sync_conditions WHERE fingerprint = ?1 AND stream_key = 'pair' AND reason = ?2",
            params![writer, reason],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).optional()).unwrap()
    }

    fn payload_is(store: &EncryptedStore, name: &str, expected: &[u8]) {
        assert!(store.get(name).unwrap().payload.expose() == expected);
    }

    fn damage_retained(store: &EncryptedStore, writer: &str) {
        store
            .fenced_write(|tx| {
                assert_eq!(
                    tx.execute(
                        "UPDATE sync_retained_lists SET envelope = X'00' WHERE fingerprint = ?1",
                        [writer]
                    )?,
                    1
                );
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn rotation_reports_unreadable_retained_list_until_verified_repair() {
        let (_root, mut store) = rig("sync-rotate-retained-repair", 70);
        let original = [
            credential(X, A, SHARED, 1, b"first shared"),
            credential(Y, A, ALONE, 1, b"only writer"),
        ];
        assert_eq!(receive(&store, A, 7, &original), SyncApplyOutcome::Applied);
        assert_eq!(
            receive(
                &store,
                B,
                3,
                &[credential(Z, B, SHARED, 1, b"second writer")]
            ),
            SyncApplyOutcome::Applied
        );
        assert_eq!(
            store
                .sync_conflict_for("credential", SHARED)
                .unwrap()
                .unwrap()
                .candidates
                .len(),
            2
        );
        let alone_version = store.get(ALONE).unwrap().record_version;

        damage_retained(&store, A);
        store
            .rotate_master_key(MasterKey::from_bytes([71; 32]))
            .unwrap();

        assert_eq!(condition(&store, A, "retained_unreadable"), Some((1, true)));
        assert_eq!(condition(&store, B, "retained_unreadable"), None);
        let first = serde_json::to_value(store.sync_feedback_for(A, "pair").unwrap()).unwrap();
        assert_eq!(first["floor"], "7");
        assert_eq!(first["held"], json!([]));
        let second = serde_json::to_value(store.sync_feedback_for(B, "pair").unwrap()).unwrap();
        assert_eq!(second["floor"], "3");
        assert_eq!(second["held"], json!([{"item_id": Z, "version": 1}]));
        assert!(store
            .sync_conflict_for("credential", SHARED)
            .unwrap()
            .is_none());
        payload_is(&store, SHARED, b"first shared");

        assert_eq!(
            receive(
                &store,
                B,
                4,
                &[credential(Z, B, SHARED, 2, b"second writer updated")]
            ),
            SyncApplyOutcome::Applied
        );
        payload_is(&store, SHARED, b"second writer updated");
        payload_is(&store, ALONE, b"only writer");
        assert_eq!(store.get(ALONE).unwrap().record_version, alone_version);
        assert_eq!(receive(&store, A, 7, &original), SyncApplyOutcome::Replay);
        assert_eq!(condition(&store, A, "retained_unreadable"), Some((1, true)));

        assert_eq!(
            receive(
                &store,
                A,
                8,
                &[
                    credential(X, A, SHARED, 2, b"repaired shared"),
                    credential(Y, A, ALONE, 2, b"repaired alone"),
                ]
            ),
            SyncApplyOutcome::Applied
        );
        assert_eq!(
            condition(&store, A, "retained_unreadable"),
            Some((1, false))
        );
        assert_eq!(condition(&store, A, "retained_repaired"), Some((1, false)));
        // B's value came into use while A's list could not be read, and stays in use.
        payload_is(&store, SHARED, b"second writer updated");
        payload_is(&store, ALONE, b"repaired alone");
    }

    #[test]
    fn owned_publish_gate_refuses_bad_ciphertext_and_does_not_clear_on_repair() {
        let (_root, mut store) = rig("sync-owned-publish-gate", 72);
        store.create(ALONE, &api_record()).unwrap();
        store.create(SHARED, &api_record()).unwrap();
        assert!(store.check_sync_owned_items_for_publish(A, "pair").unwrap());

        store
            .fenced_write(|tx| {
                tx.execute(
                    "UPDATE sync_owned_items SET corrupt = 1 WHERE name = ?1",
                    [ALONE],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(!store.check_sync_owned_items_for_publish(A, "pair").unwrap());

        store
            .fenced_write(|tx| {
                tx.execute(
                    "UPDATE sync_owned_items SET corrupt = 0, envelope = X'00' WHERE name = ?1",
                    [ALONE],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(!store.check_sync_owned_items_for_publish(A, "pair").unwrap());
        assert!(!store.check_sync_owned_items_for_publish(B, "pair").unwrap());
        store
            .rotate_master_key(MasterKey::from_bytes([73; 32]))
            .unwrap();
        assert!(!store.check_sync_owned_items_for_publish(A, "pair").unwrap());
        assert_eq!(condition(&store, A, "own_item_unreadable"), Some((1, true)));
        assert_eq!(condition(&store, B, "own_item_unreadable"), Some((1, true)));

        let updated =
            VaultRecord::new_static(CredentialKind::ApiKey, "test", b"repaired".to_vec(), None);
        store
            .overwrite_unconditional_audited(ALONE, &updated, AuditCtx::admin(AuditOp::Import))
            .unwrap();
        assert!(store.check_sync_owned_items_for_publish(A, "pair").unwrap());
        assert_eq!(condition(&store, A, "own_item_unreadable"), Some((1, true)));
        payload_is(&store, ALONE, b"repaired");
    }

    #[test]
    fn rotation_rolls_back_reseals_and_quarantine_when_audit_insert_fails() {
        let (_root, mut store) = rig("sync-rotate-rollback", 74);
        let local = SyncName::Credential(SHARED);
        store.create(SHARED, &api_record()).unwrap();
        let meta = item_meta(&store, local);
        let value = item_value(&store, local);
        let public = store.ensure_sync_key().unwrap();
        assert_eq!(
            receive(&store, A, 3, &[credential(X, A, ALONE, 1, b"first writer")]),
            SyncApplyOutcome::Applied
        );
        assert_eq!(
            receive(
                &store,
                B,
                7,
                &[credential(Y, B, ALONE, 1, b"second writer")]
            ),
            SyncApplyOutcome::Applied
        );
        damage_retained(&store, A);
        stop_audit(&store, true);

        assert!(store
            .rotate_master_key(MasterKey::from_bytes([75; 32]))
            .is_err());
        assert_eq!(store.key_id, MasterKey::from_bytes([74; 32]).key_id());
        assert_eq!(item_meta(&store, local), meta);
        assert!(item_value(&store, local) == value);
        assert_eq!(condition(&store, A, "retained_unreadable"), None);
        let second = serde_json::to_value(store.sync_feedback_for(B, "pair").unwrap()).unwrap();
        assert_eq!(second["floor"], "7");
        assert_eq!(second["held"], json!([{"item_id": Y, "version": 1}]));
        assert_eq!(store.ensure_sync_key().unwrap().key_id(), public.key_id());
        assert_eq!(store.verify_audit_chain().unwrap(), None);
    }
}
