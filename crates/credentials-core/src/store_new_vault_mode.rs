use rusqlite::params;

use super::{now_ms, policy_token::AUTHORIZATION_MODE_SETTING, EncryptedStore, StoreOpError};

impl EncryptedStore {
    /// Leave the setting ready for an older version of the vault to open this store.
    pub fn write_grants_compatibility_setting(&self) -> Result<(), StoreOpError> {
        self.fenced_write(|tx| {
            tx.execute(
                "INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, 'grants', ?2)
                 ON CONFLICT(name) DO UPDATE SET value = excluded.value, updated_at_ms = excluded.updated_at_ms
                 WHERE settings.value <> excluded.value",
                params![AUTHORIZATION_MODE_SETTING, now_ms()],
            )?;
            Ok(())
        })?;
        Ok(())
    }
}
