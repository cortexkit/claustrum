use super::{
    damaged, decoded_column, skipped, RestoreItemPreparation, RestoreItemReadError, RestoreItemRow,
};
use crate::{
    agent_secret::{self, SecretMaterial, SecretScope},
    recovery::restore_summary::RestoreReason,
    store::{
        restore_source::RestoreSourceSnapshot,
        store_agent_secrets::{serving_home_role_conn, SecretHomeRole},
        sync::restore_names::RestoreNames,
        EncryptedStore,
    },
};
use rusqlite::Row;

const COLUMNS: &str = "SELECT name, kind, state, host, path_prefix, location, origin, scope_json, \
                       incarnation, envelope, this_computer_only FROM agent_secrets";

pub(in crate::store) struct RestoreSavedSecretCandidate<'a> {
    pub(in crate::store) name: &'a str,
    scope: SecretScope,
    material: SecretMaterial,
    this_computer_only: bool,
}

pub(in crate::store) struct PreparedRestoreSavedSecret<'a> {
    pub(in crate::store) name: &'a str,
    pub(in crate::store) scope: SecretScope,
    pub(in crate::store) material: SecretMaterial,
    pub(in crate::store) this_computer_only: bool,
}

type SavedSecretRow<'a> = RestoreItemRow<RestoreSavedSecretCandidate<'a>>;

/// Visit in source position order, including rows refused before opening their envelopes.
pub(in crate::store) fn visit_restore_saved_secrets<E: From<RestoreItemReadError>>(
    source: &RestoreSourceSnapshot<'_>,
    mut visit: impl FnMut(u64, SavedSecretRow<'_>) -> Result<(), E>,
) -> Result<(), E> {
    let mut stmt = source
        .conn
        .prepare(&format!("{COLUMNS} ORDER BY name COLLATE BINARY"))
        .map_err(RestoreItemReadError::from)?;
    let mut rows = stmt.query([]).map_err(RestoreItemReadError::from)?;
    let mut position = 0;
    while let Some(row) = rows.next().map_err(RestoreItemReadError::from)? {
        position += 1;
        let name = decoded_column(row.get::<_, String>("name"))?;
        visit(position, classify(source, row, name.as_deref())?)?;
    }
    Ok(())
}

/// Reread in the same source snapshot. Missing data is a failed reread, not a skip.
pub(in crate::store) fn reread_restore_saved_secret<'a>(
    source: &RestoreSourceSnapshot<'_>,
    name: &'a str,
) -> Result<SavedSecretRow<'a>, RestoreItemReadError> {
    let mut stmt = source.conn.prepare(&format!("{COLUMNS} WHERE name = ?1"))?;
    let mut rows = stmt.query([name])?;
    classify(
        source,
        rows.next()?.ok_or(RestoreItemReadError::Storage)?,
        Some(name),
    )
}

fn classify<'a>(
    source: &RestoreSourceSnapshot<'_>,
    row: &Row<'_>,
    name: Option<&'a str>,
) -> Result<SavedSecretRow<'a>, RestoreItemReadError> {
    let Some(kind) = decoded_column(row.get::<_, String>("kind"))? else {
        return Ok(damaged());
    };
    if kind == "local_program" {
        return Ok(skipped(RestoreReason::NotPortable));
    }
    match decoded_column(row.get::<_, String>("state"))?.as_deref() {
        Some("active") => (),
        Some("corrupt") | None => return Ok(damaged()),
        Some(_) => return Ok(skipped(RestoreReason::NotActive)),
    }
    let Some(name) = name else {
        return Ok(damaged());
    };
    let Some(Some((scope, material, this_computer_only))) =
        decoded_column(open_body(source, row, name, &kind))?
    else {
        return Ok(damaged());
    };
    if !matches!(
        scope,
        SecretScope::ApiKey { .. }
            | SecretScope::ApiKeyRules { .. }
            | SecretScope::SiteLogin { .. }
            | SecretScope::SiteLoginOrigins { .. }
    ) {
        return Ok(skipped(RestoreReason::NotPortable));
    }
    Ok(RestoreItemRow::Candidate(RestoreSavedSecretCandidate {
        name,
        scope,
        material,
        this_computer_only,
    }))
}

fn open_body(
    source: &RestoreSourceSnapshot<'_>,
    row: &Row<'_>,
    name: &str,
    kind: &str,
) -> rusqlite::Result<Option<(SecretScope, SecretMaterial, bool)>> {
    let host: Option<String> = row.get("host")?;
    let prefix: Option<String> = row.get("path_prefix")?;
    let location: Option<String> = row.get("location")?;
    let origin: Option<String> = row.get("origin")?;
    let scope_json: Option<String> = row.get("scope_json")?;
    let Ok(scope) = SecretScope::from_columns(
        kind,
        host.as_deref(),
        prefix.as_deref(),
        location.as_deref(),
        origin.as_deref(),
        scope_json.as_deref(),
    ) else {
        return Ok(None);
    };
    let incarnation: String = row.get("incarnation")?;
    let envelope: Vec<u8> = row.get("envelope")?;
    let marked = row.get("this_computer_only")?;
    Ok(
        agent_secret::open(source.key, &incarnation, name, &scope, &envelope)
            .ok()
            .map(|material| (scope, material, marked)),
    )
}

impl<'a> RestoreSavedSecretCandidate<'a> {
    /// Occupancy wins before considering role or validation. Read every destination
    /// rule through the same snapshot used for the name check.
    pub(in crate::store) fn prepare(
        self,
        destination: &EncryptedStore,
        names: &RestoreNames<'_>,
    ) -> Result<RestoreItemPreparation<PreparedRestoreSavedSecret<'a>>, RestoreItemReadError> {
        use RestoreItemPreparation::*;

        if names.secret_taken(self.name)? {
            return Ok(AlreadyHere);
        }
        let conn = names.connection();
        match serving_home_role_conn(conn) {
            SecretHomeRole::Single | SecretHomeRole::Home { .. } => (),
            SecretHomeRole::Remote { .. } | SecretHomeRole::RemoteSetupIncomplete { .. } => {
                return Ok(Skipped(RestoreReason::SecretsHomeElsewhere));
            }
            SecretHomeRole::StoreError => return Err(RestoreItemReadError::Storage),
        }
        if !destination.restore_secret_put_accepted(conn, self.name, &self.scope, &self.material)? {
            return Ok(Skipped(RestoreReason::NotAcceptedHere));
        }
        Ok(Ready(self.into_prepared()))
    }

    /// A reread of an already accepted row uses the same immutable source snapshot.
    pub(in crate::store) fn into_prepared(self) -> PreparedRestoreSavedSecret<'a> {
        PreparedRestoreSavedSecret {
            name: self.name,
            scope: self.scope,
            material: self.material,
            this_computer_only: self.this_computer_only,
        }
    }
}
