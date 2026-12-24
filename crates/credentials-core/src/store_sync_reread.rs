//! Ask to read the peers' current lists once more, although they were applied already.

use super::*;
use rusqlite::{Connection, Transaction};

/// `[fingerprint, stream_key]` pairs whose current list may be applied once more,
/// although its generation was applied already.
const REREAD: &str = "sync.reread";

type Streams = BTreeSet<(String, String)>;

fn pending(conn: &Connection) -> rusqlite::Result<Streams> {
    federation_store::read_setting(conn, REREAD)?
        .map(|stored| {
            serde_json::from_str(&stored).map_err(|_| rusqlite_err("invalid sync reread list"))
        })
        .transpose()
        .map(Option::unwrap_or_default)
}

fn store_pending_tx(tx: &Transaction<'_>, streams: &Streams) -> rusqlite::Result<()> {
    let stored = serde_json::to_string(streams)
        .map_err(|_| rusqlite_err("could not encode sync reread list"))?;
    federation_store::write_setting_tx(tx, REREAD, &stored)
}

/// Items of a this-computer-only name are not kept when a list is applied, so once the
/// mark or the marked row is gone, only the peers' lists on the hub still hold them.
pub(in crate::store) fn request_reread_tx(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    let mut stmt = tx.prepare("SELECT fingerprint, stream_key FROM sync_retained_lists")?;
    let streams = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<Streams>>()?;
    if pending(tx)? != streams {
        store_pending_tx(tx, &streams)?;
    }
    Ok(())
}

/// Use up the request for one stream. Returns whether there was one.
pub(super) fn take_reread_tx(
    tx: &Transaction<'_>,
    fingerprint: &str,
    stream_key: &str,
) -> rusqlite::Result<bool> {
    let mut streams = pending(tx)?;
    let taken = streams.remove(&(fingerprint.to_owned(), stream_key.to_owned()));
    if taken {
        store_pending_tx(tx, &streams)?;
    }
    Ok(taken)
}

impl EncryptedStore {
    /// Streams whose current hub entry must be read again even if it did not change.
    pub fn sync_rereads(&self) -> Result<BTreeSet<(String, String)>, StoreOpError> {
        Ok(self.store.with_conn(pending)?)
    }

    /// Give up on one stream's request, because its current entry cannot be opened.
    /// The peer's next entry is read anyway.
    pub fn drop_sync_reread(
        &self,
        fingerprint: &str,
        stream_key: &str,
    ) -> Result<(), StoreOpError> {
        Ok(self.fenced_write(|tx| take_reread_tx(tx, fingerprint, stream_key).map(drop))?)
    }
}
