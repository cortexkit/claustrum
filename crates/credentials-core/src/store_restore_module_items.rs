use super::{
    damaged, decoded_column, skipped, RestoreItemPreparation, RestoreItemReadError, RestoreItemRow,
};
use crate::{
    recovery::{
        restore_context::RestoreRunContext,
        restore_summary::{RestoreOutcome, RestoreReason},
    },
    store::{
        module_secrets::{
            module_secret_count, open_module_secret_read_only, validate_module_secret_name,
            validate_module_secret_value, ModuleSecretOwner, MODULE_SECRET_MAX_ITEMS,
        },
        restore_source::RestoreSourceSnapshot,
        sync::restore_names::RestoreNames,
    },
};
use rusqlite::{params, Row};
use zeroize::Zeroizing;

const COLUMNS: &str =
    "SELECT module_id, name, protected, state, version, envelope FROM module_secrets";

pub(in crate::store) struct RestoreModuleItemCandidate<'a> {
    pub(in crate::store) owner: ModuleSecretOwner,
    pub(in crate::store) name: &'a str,
    value: Zeroizing<Vec<u8>>,
}

pub(in crate::store) struct PreparedRestoreModuleItem<'a> {
    pub(in crate::store) owner: ModuleSecretOwner,
    pub(in crate::store) name: &'a str,
    pub(in crate::store) value: Zeroizing<Vec<u8>>,
}

type ModuleItemRow<'a> = RestoreItemRow<RestoreModuleItemCandidate<'a>>;

/// A fresh counter for each destination pass. Names arrive grouped by module and in
/// byte order. Count existing rows once per module, then reserve a place for each
/// prepared item, whether the caller only checks or immediately inserts it.
#[derive(Default)]
pub(in crate::store) struct RestoreModulePlaces(Option<(ModuleSecretOwner, i64)>);

impl RestoreModulePlaces {
    fn reserve(
        &mut self,
        names: &RestoreNames<'_>,
        owner: &ModuleSecretOwner,
    ) -> Result<bool, RestoreItemReadError> {
        let count = match &mut self.0 {
            Some((current, count)) if current == owner => count,
            slot => {
                &mut slot
                    .insert((
                        owner.clone(),
                        module_secret_count(names.connection(), owner)?,
                    ))
                    .1
            }
        };
        if *count >= MODULE_SECRET_MAX_ITEMS as i64 {
            return Ok(false);
        }
        *count += 1;
        Ok(true)
    }
}

/// Visit in source position order. Excluded and unreadable rows still count.
pub(in crate::store) fn visit_restore_module_items<E: From<RestoreItemReadError>>(
    source: &RestoreSourceSnapshot<'_>,
    context: &RestoreRunContext,
    mut visit: impl FnMut(u64, ModuleItemRow<'_>) -> Result<(), E>,
) -> Result<(), E> {
    let mut stmt = source
        .conn
        .prepare(&format!(
            "{COLUMNS} ORDER BY module_id COLLATE BINARY, name COLLATE BINARY"
        ))
        .map_err(RestoreItemReadError::from)?;
    let mut rows = stmt.query([]).map_err(RestoreItemReadError::from)?;
    let mut position = 0;
    while let Some(row) = rows.next().map_err(RestoreItemReadError::from)? {
        position += 1;
        let owner = decoded_column(row.get::<_, String>("module_id"))?;
        let name = decoded_column(row.get::<_, String>("name"))?;
        visit(
            position,
            classify(source, context, row, owner.as_deref(), name.as_deref())?,
        )?;
    }
    Ok(())
}

/// Reread in the same source snapshot. Missing data is a failed reread, not a skip.
pub(in crate::store) fn reread_restore_module_item<'a>(
    source: &RestoreSourceSnapshot<'_>,
    context: &RestoreRunContext,
    owner: &ModuleSecretOwner,
    name: &'a str,
) -> Result<ModuleItemRow<'a>, RestoreItemReadError> {
    let mut stmt = source
        .conn
        .prepare(&format!("{COLUMNS} WHERE module_id = ?1 AND name = ?2"))?;
    let mut rows = stmt.query(params![owner.as_str(), name])?;
    classify(
        source,
        context,
        rows.next()?.ok_or(RestoreItemReadError::Storage)?,
        Some(owner.as_str()),
        Some(name),
    )
}

fn classify<'a>(
    source: &RestoreSourceSnapshot<'_>,
    context: &RestoreRunContext,
    row: &Row<'_>,
    module_id: Option<&str>,
    name: Option<&'a str>,
) -> Result<ModuleItemRow<'a>, RestoreItemReadError> {
    // Never import items owned by Connected Devices (including identities it set
    // aside) or Backup and Restore, even with an approved prefix or no protection.
    if matches!(module_id, Some("callosum" | "engram")) {
        return Ok(skipped(RestoreReason::NotPortable));
    }
    match decoded_column(row.get::<_, bool>("protected"))? {
        Some(true) => return Ok(skipped(RestoreReason::NotPortable)),
        Some(false) => (),
        None => return Ok(damaged()),
    }
    let (Some(module_id), Some(name)) = (module_id, name) else {
        return Ok(damaged());
    };
    if !context.allows_module_item(module_id, name) {
        return Ok(skipped(RestoreReason::ModuleNameNotAllowed));
    }
    // A matched id came from the validated context. Keep it for admitted items only.
    let owner = ModuleSecretOwner::new(module_id).map_err(|_| RestoreItemReadError::Storage)?;
    let unreadable = |owner| RestoreItemRow::Decided {
        outcome: RestoreOutcome::Damaged,
        reason: RestoreReason::Unreadable,
        owner: Some(owner),
    };
    match decoded_column(row.get::<_, String>("state"))?.as_deref() {
        Some("active") => (),
        Some("corrupt") | None => return Ok(unreadable(owner)),
        Some(_) => {
            return Ok(RestoreItemRow::Decided {
                outcome: RestoreOutcome::Skipped,
                reason: RestoreReason::NotActive,
                owner: Some(owner),
            })
        }
    }
    let Some(version) = decoded_column(row.get::<_, i64>("version"))?
        .and_then(|version| u64::try_from(version).ok())
        .filter(|version| *version != 0)
    else {
        return Ok(unreadable(owner));
    };
    let Some(envelope) = decoded_column(row.get::<_, Vec<u8>>("envelope"))? else {
        return Ok(unreadable(owner));
    };
    let Ok(value) = open_module_secret_read_only(source.key, module_id, name, version, &envelope)
    else {
        return Ok(unreadable(owner));
    };
    Ok(RestoreItemRow::Candidate(RestoreModuleItemCandidate {
        owner,
        name,
        value,
    }))
}

impl<'a> RestoreModuleItemCandidate<'a> {
    /// Only valid, unoccupied names reserve a place in their module.
    pub(in crate::store) fn prepare(
        self,
        names: &RestoreNames<'_>,
        places: &mut RestoreModulePlaces,
    ) -> Result<RestoreItemPreparation<PreparedRestoreModuleItem<'a>>, RestoreItemReadError> {
        use RestoreItemPreparation::*;

        if names.module_item_taken(&self.owner, self.name)? {
            return Ok(AlreadyHere);
        }
        if validate_module_secret_name(self.name).is_err()
            || validate_module_secret_value(&self.value).is_err()
        {
            return Ok(Skipped(RestoreReason::NotAcceptedHere));
        }
        if !places.reserve(names, &self.owner)? {
            return Ok(Skipped(RestoreReason::ModuleFull));
        }
        Ok(Ready(self.into_prepared()))
    }

    /// The caller already reserved a place when it accepted this snapshot row.
    pub(in crate::store) fn into_prepared(self) -> PreparedRestoreModuleItem<'a> {
        PreparedRestoreModuleItem {
            owner: self.owner,
            name: self.name,
            value: self.value,
        }
    }
}
