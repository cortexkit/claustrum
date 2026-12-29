//! A transfer must notice even a local change that was undone between two reads.
//! Ordinary write notifications can merge, and most vault writes have no bearing
//! on a transfer. Count only the relevant transitions on the writer connection.

use super::{EncryptedStore, StoreOpError};
use crate::{
    federation::{MEMBER_MAPPING_SETTING, SELF_MEMBER_SETTING},
    fleet::RECORD_KEY_ID,
    recovery::{RECOVERY_KEY_PENDING_ROW, RECOVERY_KEY_ROW},
    store::{
        federation_store::LOGIN_SHARING_SETTING, fleet_records::REMOVED_FROM_ACCOUNT_SETTING,
        fleet_store::CURRENT_FLEET_SETTING,
    },
};
use rusqlite::Connection;

impl EncryptedStore {
    /// Compare before and after collecting local evidence, then at each transfer
    /// boundary. Generations have meaning only within this open vault.
    pub fn recovery_transfer_generation(&self) -> Result<u64, StoreOpError> {
        Ok(self.store.with_conn(|conn| {
            let installed: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='table' AND name='transfer_generation')",
                [],
                |row| row.get(0),
            )?;
            if !installed {
                install(conn)?;
            }
            Self::read_recovery_transfer_generation(conn)
        })?)
    }

    /// Read an already-installed counter from the caller's writer or transaction.
    pub(in crate::store) fn read_recovery_transfer_generation(
        conn: &Connection,
    ) -> rusqlite::Result<u64> {
        conn.query_row(
            "SELECT generation FROM temp.transfer_generation",
            [],
            |row| crate::store::get_sql_uint(row, 0),
        )
    }
}

// TEMP triggers share the transaction of the change: a rollback rolls the
// counter back too. They disappear with the connection, never enter a backup,
// and are installed only when a transfer first needs them. All identifiers and
// values interpolated here are constants owned by the vault.
fn install(conn: &Connection) -> rusqlite::Result<()> {
    let tx = conn.unchecked_transaction()?;
    tx.execute_batch(
        "CREATE TEMP TABLE transfer_generation (generation INTEGER NOT NULL) STRICT;
         INSERT INTO transfer_generation VALUES (0);",
    )?;
    for (table, key, names, changed) in [
        (
            "settings",
            "name",
            &[
                CURRENT_FLEET_SETTING,
                REMOVED_FROM_ACCOUNT_SETTING,
                SELF_MEMBER_SETTING,
                MEMBER_MAPPING_SETTING,
                LOGIN_SHARING_SETTING,
            ][..],
            "OLD.value IS NOT NEW.value",
        ),
        (
            "vault_secrets",
            "name",
            &[RECOVERY_KEY_ROW, RECOVERY_KEY_PENDING_ROW][..],
            "OLD.key_id IS NOT NEW.key_id OR OLD.envelope IS NOT NEW.envelope",
        ),
        (
            "credentials",
            "credential_id",
            &[RECORD_KEY_ID][..],
            "OLD.state IS NOT NEW.state OR OLD.record_version IS NOT NEW.record_version
             OR OLD.key_id IS NOT NEW.key_id OR OLD.envelope IS NOT NEW.envelope",
        ),
    ] {
        let names = names.join("','");
        let old = format!("OLD.{key} IN ('{names}')");
        let new = format!("NEW.{key} IN ('{names}')");
        let update = format!("({old} OR {new}) AND (OLD.{key} IS NOT NEW.{key} OR {changed})");
        for (event, condition) in [("INSERT", new), ("DELETE", old), ("UPDATE", update)] {
            tx.execute_batch(&format!(
                "CREATE TEMP TRIGGER transfer_{table}_{event} AFTER {event} ON main.{table}
                 WHEN {condition} BEGIN
                   UPDATE transfer_generation SET generation = generation + 1;
                 END;"
            ))?;
        }
    }
    tx.commit()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{federation_store::write_setting_tx, taxonomy_tests::rig};

    #[test]
    fn local_transfer_generation_tracks_reversals_not_ordinary_writes() {
        let (_dir, store) = rig("transfer-local-generation", 67);
        let generation = || store.recovery_transfer_generation().unwrap();
        let initial = generation();
        store.record_removal_from_account(true).unwrap();
        store.record_removal_from_account(false).unwrap();
        assert_eq!(generation(), initial + 2);
        assert!(!store.removed_from_account().unwrap());

        store.ensure_fleet_keys(42).unwrap();
        let before = generation();
        assert_eq!(before, initial + 3);
        store
            .fenced_write(|tx| {
                write_setting_tx(tx, "unrelated", "value")?;
                tx.execute("UPDATE credentials SET updated_at_ms = 43", [])?;
                Ok(())
            })
            .unwrap();
        assert_eq!(generation(), before);

        let failed = store.fenced_write(|tx| {
            write_setting_tx(tx, CURRENT_FLEET_SETTING, &"01".repeat(16))?;
            Err::<(), _>(rusqlite::Error::InvalidQuery)
        });
        assert!(failed.is_err());
        assert_eq!(generation(), before);
        store
            .fenced_write(|tx| {
                write_setting_tx(tx, CURRENT_FLEET_SETTING, &"01".repeat(16))?;
                write_setting_tx(tx, CURRENT_FLEET_SETTING, &"02".repeat(16))?;
                write_setting_tx(tx, CURRENT_FLEET_SETTING, &"01".repeat(16))?;
                write_setting_tx(tx, CURRENT_FLEET_SETTING, &"01".repeat(16))?;
                Ok(())
            })
            .unwrap();
        assert_eq!(generation(), before + 3);
        store
            .fenced_write(|tx| {
                for state in ["retired", "active"] {
                    tx.execute(
                        "UPDATE credentials SET state=?1 WHERE credential_id=?2",
                        [state, RECORD_KEY_ID],
                    )?;
                }
                for row in [RECOVERY_KEY_PENDING_ROW, RECOVERY_KEY_ROW] {
                    tx.execute(
                        "INSERT INTO vault_secrets VALUES (?1, 'sample', X'01')",
                        [row],
                    )?;
                    tx.execute(
                        "UPDATE vault_secrets SET envelope=X'02' WHERE name=?1",
                        [row],
                    )?;
                    tx.execute("DELETE FROM vault_secrets WHERE name=?1", [row])?;
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(generation(), before + 11);
    }
}
