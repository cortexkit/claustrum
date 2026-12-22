//! The name a person knows a GitHub bot by: its App's slug, from the plain identity columns.

use rusqlite::Connection;

use super::{fleet_records::FleetRecordTransaction, EncryptedStore, StoreOpError};
use crate::agent_policy::valid_app_slug;

/// The longest name shown for a permission's subject, in Unicode scalars.
pub const MAX_SUBJECT_NAME_SCALARS: usize = 64;

/// The slug of the one active App with this id. `None` when no App or several have the id,
/// or when the slug isn't a well-formed slug of at most [`MAX_SUBJECT_NAME_SCALARS`].
fn bot_name(conn: &Connection, app_id: &str) -> rusqlite::Result<Option<String>> {
    let mut query = conn.prepare_cached(
        "SELECT github_app_slug FROM credentials WHERE state = 'active' AND github_app_id = ?1
         LIMIT 2",
    )?;
    let mut rows = query.query([app_id])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let slug: Option<String> = row.get(0)?;
    if rows.next()?.is_some() {
        return Ok(None);
    }
    Ok(slug.filter(|slug| {
        // A well-formed slug is ASCII, so its length is its scalar count.
        valid_app_slug(slug) && slug.len() <= MAX_SUBJECT_NAME_SCALARS
    }))
}

impl EncryptedStore {
    /// The display name of the bot with this GitHub App id. Opens no record.
    pub fn bot_name(&self, app_id: &str) -> Result<Option<String>, StoreOpError> {
        self.store
            .with_read(|conn| bot_name(conn, app_id))
            .map_err(Into::into)
    }
}

impl FleetRecordTransaction<'_, '_> {
    pub(crate) fn bot_name(&self, app_id: &str) -> rusqlite::Result<Option<String>> {
        bot_name(self.connection(), app_id)
    }
}

#[cfg(test)]
#[path = "store_bot_names_tests.rs"]
mod tests;
