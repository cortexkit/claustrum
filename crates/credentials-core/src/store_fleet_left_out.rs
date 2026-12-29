//! Computers and phones of a class that this version doesn't know.
//!
//! The key book leaves them out, so their signatures don't count. They are still paired, though,
//! and that must not be mistaken for a removal. Two things follow:
//! - The approval key of such a device stops counting without a removal on record
//!   (`reconcile_devices`), so it counts again as soon as the vault knows the class.
//! - If one of them signed a removal, the vault can't apply it yet. It then doesn't take the
//!   fleet's records for complete, because a permission that this removal ends would come into
//!   effect with the end of the pause. The caught-up notice is kept and counts later.

use std::collections::BTreeSet;

use cortexkit_fleet_records::{Kind, Signer};
use rusqlite::Transaction;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use super::{FleetRecordTransaction, RecordPhase};
use crate::store::federation_store::{read_setting, write_setting_tx};

const LEFT_OUT_SETTING: &str = "fleet.left_out_signers";
const CAUGHT_UP_SETTING: &str = "fleet.caught_up_kept_back";

/// Who was left out of the last key book. `None` in a set stands for one whose id or key the
/// vault couldn't read, so that it may be any of them.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct LeftOut {
    /// Machine ids.
    pub computers: BTreeSet<Option<String>>,
    /// Fingerprints of approval keys.
    pub approval_keys: BTreeSet<Option<String>>,
}

impl LeftOut {
    pub(super) fn may_hold_key(&self, fingerprint: &str) -> bool {
        named(&self.approval_keys, fingerprint)
    }

    pub(crate) fn may_have_signed(&self, signer: &Signer) -> bool {
        match signer {
            Signer::Device { fingerprint } => self.may_hold_key(fingerprint),
            Signer::Computer { box_id } => named(&self.computers, box_id),
            _ => false,
        }
    }
}

fn named(set: &BTreeSet<Option<String>>, id: &str) -> bool {
    set.iter()
        .any(|left_out| left_out.as_deref().is_none_or(|left_out| left_out == id))
}

/// A caught-up notice that doesn't count yet.
#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(in crate::store) struct KeptBackNotice {
    pub fleet_id: String,
    pub request: String,
    pub through: String,
    pub receipt_id: i64,
}

#[derive(Deserialize)]
struct Signed {
    signer: Signer,
}

/// A recovery deletes the held removals and pauses the fleet, so an earlier notice is void.
pub(super) fn discard_for_recovery(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM settings WHERE name IN (?1, ?2)",
        [LEFT_OUT_SETTING, CAUGHT_UP_SETTING],
    )?;
    Ok(())
}

impl FleetRecordTransaction<'_, '_> {
    fn stored<T: DeserializeOwned>(&self, name: &str) -> rusqlite::Result<Option<T>> {
        read_setting(self.tx, name)?
            .map(|text| serde_json::from_str(&text).map_err(|_| rusqlite::Error::InvalidQuery))
            .transpose()
    }

    fn forget_setting(&self, name: &str) -> rusqlite::Result<()> {
        self.tx
            .execute("DELETE FROM settings WHERE name = ?1", [name])?;
        Ok(())
    }

    /// Write only a change, so that repeated reads wake nobody.
    pub(crate) fn set_left_out(&self, left_out: &LeftOut) -> rusqlite::Result<()> {
        if self
            .stored::<LeftOut>(LEFT_OUT_SETTING)?
            .unwrap_or_default()
            == *left_out
        {
            return Ok(());
        }
        if *left_out == LeftOut::default() {
            return self.forget_setting(LEFT_OUT_SETTING);
        }
        write_setting_tx(self.tx, LEFT_OUT_SETTING, &super::encode(left_out)?)
    }

    /// A removal may still need checking, or the checked book may have left out its signer.
    pub(in crate::store) fn removal_blocks_caught_up(&self, fleet: &str) -> rusqlite::Result<bool> {
        let left_out = self.stored::<LeftOut>(LEFT_OUT_SETTING)?;
        for record in self.held_records()? {
            if record.phase != RecordPhase::Held
                || record.header.kind != Kind::Revoke
                || record.header.fleet_id != fleet
            {
                continue;
            }
            if matches!(
                record.answer.reason.as_deref(),
                Some("keybook_unavailable" | "fleet_mismatch" | "no_current_fleet")
            ) {
                return Ok(true);
            }
            let Some(left_out) = &left_out else { continue };
            for container in self.containers(&record.header.key)? {
                let signed: Signed = serde_json::from_slice(&container.bytes)
                    .map_err(|_| rusqlite::Error::InvalidQuery)?;
                if left_out.may_have_signed(&signed.signer) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    pub(in crate::store) fn keep_back_caught_up(
        &self,
        notice: &KeptBackNotice,
    ) -> rusqlite::Result<()> {
        write_setting_tx(self.tx, CAUGHT_UP_SETTING, &super::encode(notice)?)
    }

    pub(in crate::store) fn kept_back_caught_up(&self) -> rusqlite::Result<Option<KeptBackNotice>> {
        self.stored(CAUGHT_UP_SETTING)
    }

    /// Whether a caught-up notice for `fleet` is here and waits for such a removal. Asking
    /// Connected Devices for another one wouldn't help.
    pub(crate) fn caught_up_is_kept_back(&self, fleet: &str) -> rusqlite::Result<bool> {
        Ok(self
            .kept_back_caught_up()?
            .is_some_and(|notice| notice.fleet_id == fleet))
    }
}
