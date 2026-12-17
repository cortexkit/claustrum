//! Recorded safety values and the advisory copy used outside write transactions.

use super::{
    federation_store::{read_setting, write_setting_tx},
    EncryptedStore, StoreOpError,
};
use crate::settings::{
    MediaKeysForNewKeys, SafetySettings, TerminalWidening, MEDIA_KEYS_FOR_NEW_KEYS,
    TERMINAL_WIDENING,
};
use rusqlite::{Connection, Transaction};

impl MediaKeysForNewKeys {
    /// Read the setting in force. A guarded write must pass its own transaction.
    pub fn read(conn: &Connection) -> rusqlite::Result<Self> {
        Ok(Self::from_stored(
            read_setting(conn, MEDIA_KEYS_FOR_NEW_KEYS)?.as_deref(),
        ))
    }

    /// Apply the recorded choice to default groups only. For a write, `conn` is
    /// the deposit's own transaction, never the advisory settings cache.
    pub(crate) fn filter_defaults(
        conn: &Connection,
        categories: &mut Vec<String>,
        media: Option<bool>,
    ) -> rusqlite::Result<bool> {
        let group = crate::catalog::CredentialCategory::MediaProvider.as_str();
        if categories.iter().any(|category| category == group)
            && Self::read(conn)? == Self::Ask
            && media != Some(true)
        {
            categories.retain(|category| category != group);
            return Ok(true);
        }
        Ok(false)
    }
}

impl TerminalWidening {
    /// Read the setting in force. A guarded write must pass its own transaction.
    pub fn read(conn: &Connection) -> rusqlite::Result<Self> {
        Ok(Self::from_stored(
            read_setting(conn, TERMINAL_WIDENING)?.as_deref(),
        ))
    }
}

impl SafetySettings {
    pub fn read(conn: &Connection) -> rusqlite::Result<Self> {
        Ok(Self {
            media_keys_for_new_keys: MediaKeysForNewKeys::read(conn)?,
            terminal_widening: TerminalWidening::read(conn)?,
        })
    }
}

/// Changes deferred until after the rest of the approved view applies successfully.
pub struct SafetyLowerings {
    media: Option<MediaKeysForNewKeys>,
    terminal: Option<TerminalWidening>,
}

impl EncryptedStore {
    /// For plans, previews and provider rows only, not for admitting a write.
    /// A failed read is strict for this use; it does not fill the cache.
    pub fn advisory_safety_settings(&self) -> SafetySettings {
        let mut cached = self.safety_settings.lock().unwrap();
        if cached.is_none() {
            *cached = self.store.with_conn(SafetySettings::read).ok();
        }
        cached.unwrap_or(SafetySettings::STRICT)
    }

    /// After rejecting a view, reload what actually committed. Leave the copy unread on
    /// error so an advisory reader tries the store again without a new delivery.
    pub fn reload_safety_settings(&self) {
        let mut cached = self.safety_settings.lock().unwrap();
        *cached = self.store.with_conn(SafetySettings::read).ok();
    }

    pub fn record_safety_raises(
        &self,
        wanted: SafetySettings,
    ) -> Result<SafetyLowerings, StoreOpError> {
        // Hold the advisory lock through the commit so a concurrent reload cannot
        // publish an older snapshot after the write.
        let mut cached = self.safety_settings.lock().unwrap();
        let (raised, lowerings) = self.fenced_write(|tx| {
            let before = SafetySettings::read(tx)?;
            let raised = SafetySettings {
                media_keys_for_new_keys: before
                    .media_keys_for_new_keys
                    .max(wanted.media_keys_for_new_keys),
                terminal_widening: before.terminal_widening.max(wanted.terminal_widening),
            };
            let lowerings = SafetyLowerings {
                media: (wanted.media_keys_for_new_keys < before.media_keys_for_new_keys)
                    .then_some(wanted.media_keys_for_new_keys),
                terminal: (wanted.terminal_widening < before.terminal_widening)
                    .then_some(wanted.terminal_widening),
            };
            write_changed(tx, before, raised)?;
            Ok((raised, lowerings))
        })?;
        *cached = Some(raised);
        Ok(lowerings)
    }

    pub fn record_safety_lowerings(&self, lowerings: SafetyLowerings) -> Result<(), StoreOpError> {
        self.commit_config_after_login(lowerings, None)
    }

    /// Keep a failed sync-setting write from leaving safety lowerings committed.
    pub fn record_config_after_login(
        &self,
        lowerings: SafetyLowerings,
        secrets_sync: bool,
    ) -> Result<(), StoreOpError> {
        self.commit_config_after_login(lowerings, Some(secrets_sync))
    }

    fn commit_config_after_login(
        &self,
        lowerings: SafetyLowerings,
        secrets_sync: Option<bool>,
    ) -> Result<(), StoreOpError> {
        if lowerings.media.is_none() && lowerings.terminal.is_none() && secrets_sync.is_none() {
            return Ok(());
        }
        let mut cached = self.safety_settings.lock().unwrap();
        let lowered = self.fenced_write(|tx| {
            let before = SafetySettings::read(tx)?;
            let lowered = SafetySettings {
                media_keys_for_new_keys: lowerings.media.unwrap_or(before.media_keys_for_new_keys),
                terminal_widening: lowerings.terminal.unwrap_or(before.terminal_widening),
            };
            write_changed(tx, before, lowered)?;
            if let Some(enabled) = secrets_sync {
                Self::write_secrets_sync_tx(tx, enabled)?;
            }
            Ok(lowered)
        })?;
        *cached = Some(lowered);
        Ok(())
    }
}

fn write_changed(
    tx: &Transaction<'_>,
    before: SafetySettings,
    after: SafetySettings,
) -> rusqlite::Result<()> {
    if before.media_keys_for_new_keys != after.media_keys_for_new_keys {
        write_setting_tx(
            tx,
            MEDIA_KEYS_FOR_NEW_KEYS,
            after.media_keys_for_new_keys.as_str(),
        )?;
    }
    if before.terminal_widening != after.terminal_widening {
        write_setting_tx(tx, TERMINAL_WIDENING, after.terminal_widening.as_str())?;
    }
    Ok(())
}
