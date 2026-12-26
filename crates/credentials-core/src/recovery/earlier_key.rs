//! A note that the vault counts an earlier recovery key again.
//!
//! Taking back an update, or restoring a copy, puts an older store beside the `recovery/`
//! folder of today. If a new recovery key was made in between, that store lists the old one,
//! and the start writes the master key's wrap for it again. From then on the paper with the
//! new words opens nothing, and nobody would notice before the day they are needed.
//!
//! The note is a file with the id of the key that counts again, in the open as in the store.
//! It says something only while the vault still keeps that key, so a new key ends it, also
//! one that a version without this file makes. It isn't a row of the store, because the
//! next older store put back would bring its own rows.

use super::{status::read_status, wrap_file::publish_file, wrap_file::DIRECTORY};
use std::{fs, io, path::Path};

const FILE: &str = "earlier-key-counts";

/// Write the note before the wrap: if a stop separates the two, the next start finds the
/// other key's wrap once more.
pub(super) fn write(data_dir: &Path, key_id: &str) -> io::Result<()> {
    publish_file(data_dir, FILE, key_id.as_bytes(), |temporary, note| {
        cortexkit_lease::durable_replace(temporary, note)
    })
}

/// A new key was made, so the note is over. The id in it would end it too, unless the person
/// brings the same old key back on purpose.
pub(crate) fn remove(data_dir: &Path) {
    let _ = fs::remove_file(data_dir.join(DIRECTORY).join(FILE));
}

pub(super) fn is_noted(data_dir: &Path, key_id: &str) -> bool {
    fs::read_to_string(data_dir.join(DIRECTORY).join(FILE)).is_ok_and(|noted| noted == key_id)
}

pub(super) fn sentence(key_id: &str) -> String {
    format!(
        "The recovery key with the ID {key_id} counts again, because an earlier state of the \
         vault was put back. If you made a newer one, it no longer opens this vault: make a new \
         one with ck auth recovery-key create --replace."
    )
}

/// What the vault's health says while an earlier recovery key counts again.
pub fn earlier_key_health_detail(data_dir: &Path) -> Option<String> {
    let status = read_status(data_dir).ok()?;
    let key_id = status.key_id.filter(|_| status.earlier_key_counts)?;
    Some(sentence(&key_id))
}
