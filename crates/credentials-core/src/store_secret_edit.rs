//! Review and commit edits without carrying a secret value across the confirmation.

use super::secret_coverage::single_rules;
use super::secret_edit_init::{canonical_rules, mint_rule_id};
use super::store_agent_secrets::{end_secret_permissions_tx, phone, serving_home_role_conn};
use super::sync::{SyncChangeReview, SyncName};
use super::{now_ms, rusqlite_err, EncryptedStore, StoreOpError, SyncResolveCandidate};
use crate::agent_secret::{self, SecretError, SecretMaterial, SecretScope, ValidationError};
use crate::audit::{payload_fingerprint, AuditOp};
use crate::secret::Secret;
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde_json::Value;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[path = "store_secret_deposit_replace.rs"]
mod deposit;
#[path = "store_secret_edit_rules.rs"]
pub(in crate::store) mod rules;
pub use deposit::{DepositReplaces, PhoneDepositReplacement};

/// A checked caller's request. The caller identity is supplied separately by the route,
/// not by the request, and the base64 material is never formatted for diagnostics.
pub struct SecretEdit<'a> {
    pub edit_id: &'a str,
    pub name: &'a str,
    pub incarnation: &'a str,
    pub revision: u64,
    pub scope: Option<&'a Value>,
    pub material_b64url: Option<&'a str>,
    pub items: Option<&'a [SyncResolveCandidate]>,
}

/// Current row metadata for the confirmation and for a stale-edit reply.
#[derive(Debug, PartialEq, Eq)]
pub struct SecretEditRow {
    pub name: String,
    pub incarnation: String,
    pub revision: u64,
    pub scope: SecretScope,
    pub this_computer_only: bool,
    pub unproven: bool,
}

#[derive(Debug)]
pub enum SecretEditError {
    Store(StoreOpError),
    Deposit(SecretError),
    InvalidParams,
    LastWebsite,
    LimitExceeded,
    RowChanged { row: Option<Box<SecretEditRow>> },
}

impl std::fmt::Display for SecretEditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(error) => error.fmt(f),
            Self::Deposit(error) => f.write_str(error.code()),
            Self::InvalidParams => f.write_str("invalid_params"),
            Self::LastWebsite => f.write_str("last_website"),
            Self::LimitExceeded => f.write_str("limit_exceeded"),
            Self::RowChanged { .. } => f.write_str("row_changed"),
        }
    }
}

impl std::error::Error for SecretEditError {}

impl From<StoreOpError> for SecretEditError {
    fn from(error: StoreOpError) -> Self {
        Self::Store(error)
    }
}

impl From<ValidationError> for SecretEditError {
    fn from(error: ValidationError) -> Self {
        match error {
            ValidationError::InvalidParams => Self::InvalidParams,
            ValidationError::LimitExceeded => Self::LimitExceeded,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct SecretEditReply {
    pub already_edited: bool,
    pub incarnation: String,
    pub revision: u64,
}

pub enum SecretEditOutcome {
    Complete(SecretEditReply),
    Confirm(Box<SecretEditReview>),
}

/// A review saves the incarnation, revision, displayed changes and a keyed request
/// digest. The commit checks the request and current row again under the write lock.
pub struct SecretEditReview {
    row: SecretEditRow,
    added: Vec<SecretScope>,
    removed: Vec<SecretScope>,
    replaces_value: bool,
    synced: bool,
    request_mac: [u8; 32],
    caller: String,
    edit_id: String,
}

impl SecretEditReview {
    pub fn row(&self) -> &SecretEditRow {
        &self.row
    }

    pub fn added(&self) -> &[SecretScope] {
        &self.added
    }

    pub fn removed(&self) -> &[SecretScope] {
        &self.removed
    }

    pub fn replaces_value(&self) -> bool {
        self.replaces_value
    }

    pub fn synced(&self) -> bool {
        self.synced
    }

    fn unchanged(&self) -> bool {
        !self.replaces_value && self.added.is_empty() && self.removed.is_empty()
    }

    fn matches(&self, current: &Self) -> bool {
        self.row == current.row
            && self.added == current.added
            && self.removed == current.removed
            && self.synced == current.synced
    }
}

struct CheckedEdit {
    review: SecretEditReview,
    scope: SecretScope,
    material: SecretMaterial,
}

enum Checked {
    Complete(SecretEditReply),
    Pending(Box<CheckedEdit>),
}

struct EditTarget<'a> {
    name: &'a str,
    incarnation: &'a str,
    revision: u64,
    items: Option<&'a [SyncResolveCandidate]>,
}

struct EditReceipt<'a> {
    caller: &'a str,
    edit_id: &'a str,
    request_mac: [u8; 32],
}

impl EditReceipt<'_> {
    fn existing(&self, conn: &Connection) -> rusqlite::Result<Option<(bool, SecretEditReply)>> {
        conn.query_row(
            "SELECT request_mac, incarnation, revision FROM secret_edit_receipts WHERE caller=?1 AND edit_id=?2",
            params![self.caller, self.edit_id],
            |r| Ok((
                self.request_mac.as_slice().ct_eq(&r.get::<_, Vec<u8>>(0)?).into(),
                SecretEditReply {
                    already_edited: true,
                    incarnation: r.get(1)?,
                    revision: super::get_sql_uint::<u64>(r, 2)?,
                },
            )),
        ).optional()
    }
}

enum EditInput<'a> {
    Admin(&'a SecretEdit<'a>),
    Deposit(deposit::DepositValue<'a>),
}

impl SecretEdit<'_> {
    fn target(&self) -> EditTarget<'_> {
        EditTarget {
            name: self.name,
            incarnation: self.incarnation,
            revision: self.revision,
            items: self.items,
        }
    }

    fn fingerprint(&self, key: &[u8; 32]) -> rusqlite::Result<[u8; 32]> {
        let fields = serde_json::to_vec(&(
            1,
            self.name,
            self.incarnation,
            self.revision,
            self.scope.is_some(),
            self.scope,
            self.items,
        ))
        .map_err(|_| rusqlite_err("secret edit request encoding failed"))?;
        let mut bytes = Zeroizing::new(Vec::new());
        agent_secret::push_field(&mut bytes, b"claustrum/secret-edit-receipt/v1");
        agent_secret::push_field(&mut bytes, &fields);
        if let Some(material) = self.material_b64url {
            agent_secret::push_field(&mut bytes, material.as_bytes());
        }
        Ok(payload_fingerprint(key, &bytes))
    }

    fn validate_shape(&self) -> Result<(), SecretEditError> {
        if !crate::valid_ulid(self.edit_id)
            || (self.scope.is_none() && self.material_b64url.is_none())
            || self
                .items
                .is_some_and(|items| !super::sync::valid_sync_items(items))
        {
            return Err(SecretEditError::InvalidParams);
        }
        agent_secret::validate_name(self.name).map_err(Into::into)
    }
}

impl EncryptedStore {
    /// Read all edit preconditions using one snapshot. A repeat is answered directly;
    /// an unchanged scope records only the receipt, without asking for confirmation.
    /// `admit` checks the authenticated caller without writing. Its guard, if any,
    /// keeps the admission current until an unchanged edit's receipt commits.
    pub fn review_secret_edit<G>(
        &self,
        edit: &SecretEdit<'_>,
        caller: &str,
        admit: &impl Fn(&Connection) -> Result<G, StoreOpError>,
    ) -> Result<SecretEditOutcome, SecretEditError> {
        let request_mac = edit
            .fingerprint(&self.audit_key)
            .map_err(super::store_sql_error)?;
        let checked = self
            .store
            .with_conn(|conn| {
                let read = conn.unchecked_transaction()?;
                let _guard = match admit(&read) {
                    Ok(guard) => guard,
                    Err(error) => return Ok(Err(error.into())),
                };
                self.check_secret_edit(&read, edit, caller, request_mac, None)
            })
            .map_err(StoreOpError::from)??;
        match checked {
            Checked::Complete(reply) => Ok(SecretEditOutcome::Complete(reply)),
            Checked::Pending(checked) if checked.review.unchanged() => self
                .commit_secret_edit(edit, caller, &checked.review, admit)
                .map(SecretEditOutcome::Complete),
            Checked::Pending(checked) => Ok(SecretEditOutcome::Confirm(Box::new(checked.review))),
        }
    }

    /// Commit only after the caller confirmed the review. Admission is checked
    /// inside the write transaction, and any guard it provides lives through commit.
    pub fn commit_secret_edit<G>(
        &self,
        edit: &SecretEdit<'_>,
        caller: &str,
        review: &SecretEditReview,
        admit: &impl Fn(&Connection) -> Result<G, StoreOpError>,
    ) -> Result<SecretEditReply, SecretEditError> {
        let request_mac = edit
            .fingerprint(&self.audit_key)
            .map_err(super::store_sql_error)?;
        let mut admission_guard = None;
        let write = |tx: &Transaction<'_>| {
            admission_guard = Some(match admit(tx) {
                Ok(guard) => guard,
                Err(error) => return Ok(Err(error.into())),
            });
            match self.check_secret_edit(tx, edit, caller, request_mac, Some(review))? {
                Err(refusal) => Ok(Err(refusal)),
                Ok(Checked::Complete(reply)) => Ok(Ok(reply)),
                Ok(Checked::Pending(checked)) => {
                    self.write_secret_edit(tx, &edit.target(), *checked)
                }
            }
        };
        if review.unchanged() {
            // The only possible change is the receipt. Do not refresh grant projections or
            // notify inventory listeners as though the secret or its permissions changed.
            return self
                .epoch_fenced_transaction(write)
                .map_err(StoreOpError::from)?;
        }
        self.fenced_write_or_rollback(write)
            .map_err(StoreOpError::from)?
    }

    fn check_secret_edit(
        &self,
        conn: &Connection,
        edit: &SecretEdit<'_>,
        caller: &str,
        request_mac: [u8; 32],
        review: Option<&SecretEditReview>,
    ) -> rusqlite::Result<Result<Checked, SecretEditError>> {
        if !super::secret_edit_init::initialized(conn)? {
            return Err(rusqlite_err("secret edit metadata is not initialized"));
        }
        let receipt = EditReceipt {
            caller,
            edit_id: edit.edit_id,
            request_mac,
        };
        if let Some((matches, reply)) = receipt.existing(conn)? {
            return Ok(if matches {
                Ok(Checked::Complete(reply))
            } else {
                Err(SecretEditError::InvalidParams)
            });
        }
        if let Err(refusal) = edit.validate_shape() {
            return Ok(Err(refusal));
        }
        self.check_secret_edit_row(
            conn,
            &edit.target(),
            EditInput::Admin(edit),
            receipt,
            review,
        )
    }

    fn check_secret_edit_row(
        &self,
        conn: &Connection,
        target: &EditTarget<'_>,
        input: EditInput<'_>,
        receipt: EditReceipt<'_>,
        review: Option<&SecretEditReview>,
    ) -> rusqlite::Result<Result<Checked, SecretEditError>> {
        if review.is_some_and(|review| {
            review.caller != receipt.caller
                || review.edit_id != receipt.edit_id
                || !bool::from(review.request_mac.ct_eq(&receipt.request_mac))
        }) {
            return Ok(Err(SecretEditError::InvalidParams));
        }
        let Some((row, old_material)) = self.read_secret_edit_row(conn, target.name)? else {
            let error = if review.is_some() {
                SecretEditError::RowChanged { row: None }
            } else {
                StoreOpError::NotFound.into()
            };
            return Ok(Err(error));
        };
        if row.incarnation != target.incarnation
            || row.revision != target.revision
            || matches!(&input, EditInput::Deposit(value) if value.scope != row.scope)
            || review.is_some_and(|review| review.row != row)
        {
            return Ok(Err(SecretEditError::RowChanged {
                row: Some(Box::new(row)),
            }));
        }
        let name = SyncName::Secret(target.name);
        if let Some(refusal) = super::sync::replacement::refusal(conn, target.name)? {
            return Ok(Err(refusal.into()));
        }
        match SyncChangeReview::Person(target.items).check(self, conn, name)? {
            Ok(_) => {}
            // The key is still here; only what the person reviewed is no longer current.
            Err(StoreOpError::SyncChangeStale) => {
                return Ok(Err(SecretEditError::RowChanged {
                    row: Some(Box::new(row)),
                }))
            }
            Err(refusal) => return Ok(Err(refusal.into())),
        }
        if let Err(refusal) = serving_home_role_conn(conn).local_create_allowed() {
            return Ok(Err(refusal.into()));
        }
        let contents = match input {
            EditInput::Admin(edit) => edit_contents(edit, &row.scope),
            EditInput::Deposit(value) => value
                .open(self, conn)
                .map(|material| (value.scope, Some(material))),
        };
        let (scope, replacement) = match contents {
            Ok((scope, replacement)) => {
                match replacement
                    .map(|value| keep_empty_login_fields(value, &old_material))
                    .transpose()
                {
                    Ok(replacement) => (scope, replacement),
                    Err(error) => return Ok(Err(error)),
                }
            }
            Err(error) => return Ok(Err(error)),
        };
        let adds_first_website = matches!(row.scope, SecretScope::ProgramsOnly)
            && !matches!(scope, SecretScope::ProgramsOnly);
        let material_to_check = replacement
            .as_ref()
            .or(adds_first_website.then_some(&old_material));
        if adds_first_website && replacement.is_none() {
            if let Err(error) = agent_secret::validate_material_for_scope(&scope, &old_material) {
                return Ok(Err(error.into()));
            }
        }
        let added = difference(&scope, &row.scope)?;
        let removed = difference(&row.scope, &scope)?;
        let added_ports =
            (!added.is_empty()).then(|| added.iter().any(SecretScope::names_port_or_address));
        if let Some(refusal) = self.secret_write_scope_refusal(
            conn,
            target.name,
            &scope,
            material_to_check,
            added_ports,
            |conn, name| Ok(phone::setting_enabled(conn, name)),
        )? {
            return Ok(Err(refusal.into()));
        }
        let current = SecretEditReview {
            row,
            added,
            removed,
            replaces_value: replacement.is_some(),
            synced: self.has_live_sync_items(conn, name)?,
            request_mac: receipt.request_mac,
            caller: receipt.caller.to_owned(),
            edit_id: receipt.edit_id.to_owned(),
        };
        if review.is_some_and(|review| !review.matches(&current)) {
            return Ok(Err(SecretEditError::RowChanged {
                row: Some(Box::new(current.row)),
            }));
        }
        Ok(Ok(Checked::Pending(Box::new(CheckedEdit {
            review: current,
            scope,
            material: replacement.unwrap_or(old_material),
        }))))
    }

    fn read_secret_edit_row(
        &self,
        conn: &Connection,
        name: &str,
    ) -> rusqlite::Result<Option<(SecretEditRow, SecretMaterial)>> {
        let Some((incarnation, scope)) = super::fleet_records::secrets::secret_scope(conn, name)?
        else {
            return Ok(None);
        };
        let (blob, revision, unproven) = conn.query_row(
            "SELECT envelope, revision, unproven FROM agent_secrets WHERE name=?1",
            [name],
            |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    super::get_sql_uint::<u64>(r, 1)?,
                    r.get(2)?,
                ))
            },
        )?;
        let Ok(material) = agent_secret::open(&self.key, &incarnation, name, &scope, &blob) else {
            return Ok(None);
        };
        Ok(Some((
            SecretEditRow {
                name: name.to_owned(),
                incarnation,
                revision,
                scope,
                unproven,
                this_computer_only: super::this_computer_only::secret_marked(conn, name)?,
            },
            material,
        )))
    }

    fn write_secret_edit(
        &self,
        tx: &Transaction<'_>,
        target: &EditTarget<'_>,
        checked: CheckedEdit,
    ) -> rusqlite::Result<Result<SecretEditReply, SecretEditError>> {
        let unchanged = checked.review.unchanged();
        let CheckedEdit {
            review,
            scope,
            material,
        } = checked;
        let (incarnation, revision) = if unchanged {
            (review.row.incarnation, review.row.revision)
        } else {
            let name = SyncName::Secret(target.name);
            if let Err(refusal) = SyncChangeReview::Person(target.items).prepare(self, tx, name)? {
                return Ok(Err(refusal.into()));
            }
            let sync = self.sync_local_before_tx(tx, name)?;
            let row = &review.row;
            let new_incarnation = self.reseal_secret_edit(tx, row, &scope, &material)?;
            self.sync_local_edit_finish_tx(tx, sync, &new_incarnation)?;
            let revision = row.revision + 1;
            phone::audit(
                tx,
                &self.audit_key,
                AuditOp::SecretEdit,
                Some(format!("secret|{}", target.name)),
                &review.caller,
                &[new_incarnation.as_bytes(), &revision.to_le_bytes()],
            )?;
            (new_incarnation, revision)
        };
        tx.execute(
            "INSERT INTO secret_edit_receipts (caller, edit_id, request_mac, incarnation, revision)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                review.caller,
                review.edit_id,
                &review.request_mac[..],
                incarnation,
                super::sql_i64(revision)?
            ],
        )?;
        Ok(Ok(SecretEditReply {
            already_edited: false,
            incarnation,
            revision,
        }))
    }

    /// Once the mark is set, later sync items of this name will be ignored. Give
    /// the row a new sync identity before its old item is retired. A row whose
    /// rule history is in doubt must also give up its local reviews.
    pub(super) fn reset_secret_sync_identity_for_mark_tx(
        &self,
        tx: &Transaction<'_>,
        name: &str,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        if super::read_schema_version(tx)? < super::SECRET_EDIT_SCHEMA_VERSION {
            return Ok(Ok(()));
        }
        let Some((incarnation, unproven)) = tx
            .query_row(
                "SELECT incarnation, unproven FROM agent_secrets
                 WHERE name=?1 AND kind IN ('agent_api_key', 'site_login')",
                [name],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?)),
            )
            .optional()?
        else {
            return Ok(Ok(()));
        };
        if unproven {
            let Some((row, material)) = self.read_secret_edit_row(tx, name)? else {
                return Ok(Err(StoreOpError::ThisComputerOnlyNotApplicable));
            };
            self.reseal_secret_edit(tx, &row, &row.scope, &material)?;
        } else {
            tx.execute(
                "UPDATE agent_secrets SET lineage=?2, held_item=NULL, held_version=NULL
                 WHERE incarnation=?1",
                params![incarnation, mint_rule_id()?],
            )?;
            tx.execute(
                "UPDATE agent_secret_rules SET sync_id=NULL WHERE incarnation=?1",
                [&incarnation],
            )?;
        }
        Ok(Ok(()))
    }

    fn reseal_secret_edit(
        &self,
        tx: &Transaction<'_>,
        row: &SecretEditRow,
        scope: &SecretScope,
        material: &SecretMaterial,
    ) -> rusqlite::Result<String> {
        let now = now_ms();
        let renew = row.unproven && !matches!(scope, SecretScope::LocalProgram { .. });
        let incarnation = if renew {
            mint_rule_id()?
        } else {
            row.incarnation.clone()
        };
        let lineage = if matches!(scope, SecretScope::LocalProgram { .. }) {
            None
        } else if renew {
            Some(mint_rule_id()?)
        } else {
            let lineage: Option<String> = tx.query_row(
                "SELECT COALESCE(lineage, held_item || '@' || held_version) FROM agent_secrets WHERE name=?1",
                [&row.name], |r| r.get(0),
            )?;
            Some(match lineage {
                Some(lineage) => lineage,
                None => mint_rule_id()?,
            })
        };
        if renew {
            rules::cancel_incarnation_preparations(tx, &row.incarnation, now)?;
            end_secret_permissions_tx(self, tx, &row.name, &row.incarnation, false, now)?;
        }
        rules::change(self, tx, &row.incarnation, (!renew).then_some(scope), now)?;
        self.write_edited_secret_row(tx, &row.name, &incarnation, scope, material)?;
        tx.execute(
            "UPDATE agent_secrets SET lineage=?2, unproven=0,
             held_item=CASE WHEN ?3 THEN NULL ELSE held_item END,
             held_version=CASE WHEN ?3 THEN NULL ELSE held_version END WHERE name=?1",
            params![row.name, lineage, renew],
        )?;
        if renew {
            super::secret_coverage::seed_rules(tx, &incarnation, scope)?;
        }
        clear_release_replies(tx, &row.incarnation)?;
        Ok(incarnation)
    }

    pub(super) fn write_edited_secret_row(
        &self,
        tx: &Transaction<'_>,
        name: &str,
        incarnation: &str,
        scope: &SecretScope,
        material: &SecretMaterial,
    ) -> rusqlite::Result<()> {
        self.end_program_starts_for_value_change(tx, name, incarnation, material)?;
        let envelope = agent_secret::seal(&self.key, incarnation, name, scope, material)
            .map_err(|_| rusqlite_err("secret seal failed"))?;
        let scope_json = scope
            .scope_json()
            .map_err(|_| rusqlite_err("secret scope encoding failed"))?;
        let (host, prefix, location, origin) = phone::columns(scope);
        tx.execute(
            "UPDATE agent_secrets SET incarnation=?2, host=?3, path_prefix=?4, location=?5,
             origin=?6, scope_json=?7, key_id=?8, envelope=?9, revision=revision+1 WHERE name=?1",
            params![
                name,
                incarnation,
                host,
                prefix,
                location,
                origin,
                scope_json,
                self.key_id.to_hex(),
                envelope
            ],
        )?;
        Ok(())
    }
}

fn edit_contents(
    edit: &SecretEdit<'_>,
    live: &SecretScope,
) -> Result<(SecretScope, Option<SecretMaterial>), SecretEditError> {
    let scope = match edit.scope {
        None => live.clone(),
        Some(fields) => edit_scope(live, fields)?,
    };
    let replacement = edit
        .material_b64url
        .map(|material| agent_secret::decode_put_material(&scope, material))
        .transpose()?;
    Ok((scope, replacement))
}

/// Nobody can read a saved login back, so a person who changes only the password can't send
/// the rest again. An empty field of a login therefore stays as it is.
fn keep_empty_login_fields(
    value: SecretMaterial,
    old: &SecretMaterial,
) -> Result<SecretMaterial, SecretEditError> {
    let (
        SecretMaterial::SiteLogin {
            username,
            password,
            otpauth,
        },
        SecretMaterial::SiteLogin {
            username: old_username,
            password: old_password,
            otpauth: old_otpauth,
        },
    ) = (&value, old)
    else {
        return Ok(value);
    };
    if username.expose().is_empty() && password.expose().is_empty() && otpauth.is_none() {
        return Err(SecretEditError::InvalidParams);
    }
    let keep = |new: &Secret<String>, old: &Secret<String>| {
        Secret::new(
            if new.expose().is_empty() { old } else { new }
                .expose()
                .clone(),
        )
    };
    Ok(SecretMaterial::SiteLogin {
        username: keep(username, old_username),
        password: keep(password, old_password),
        otpauth: otpauth
            .as_ref()
            .or(old_otpauth.as_ref())
            .map(|uri| Secret::new(uri.expose().clone())),
    })
}

fn edit_scope(live: &SecretScope, fields: &Value) -> Result<SecretScope, SecretEditError> {
    const API_FIELDS: &[&str] = &["host", "path_prefix", "port", "rules"];
    let object = fields.as_object().ok_or(SecretEditError::InvalidParams)?;
    if matches!(live, SecretScope::ProgramsOnly) {
        let mut websites = object.clone();
        let location = websites
            .remove("location")
            .ok_or(SecretEditError::InvalidParams)?;
        let location = location.as_str().ok_or(SecretEditError::InvalidParams)?;
        if websites
            .keys()
            .any(|key| !API_FIELDS.contains(&key.as_str()))
        {
            return Err(SecretEditError::InvalidParams);
        }
        return Ok(
            SecretScope::from_input(live.kind(), &Value::Object(websites), Some(location))?
                .canonicalized()?,
        );
    }
    let (location, allowed, list): (_, &[_], _) = match live {
        SecretScope::ApiKey { location, .. } | SecretScope::ApiKeyRules { location, .. } => {
            (Some(location.as_str()), API_FIELDS, "rules")
        }
        SecretScope::SiteLogin { .. } | SecretScope::SiteLoginOrigins { .. } => {
            (None, &["origin", "origins"], "origins")
        }
        _ => return Err(SecretEditError::InvalidParams),
    };
    if object.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(SecretEditError::InvalidParams);
    }
    if fields[list].as_array().is_some_and(Vec::is_empty) {
        return Err(SecretEditError::LastWebsite);
    }
    Ok(SecretScope::from_input(live.kind(), fields, location)?.canonicalized()?)
}

fn difference(scope: &SecretScope, previous: &SecretScope) -> rusqlite::Result<Vec<SecretScope>> {
    let keys = canonical_rules(previous)?;
    single_rules(scope)
        .into_iter()
        .filter_map(|rule| match canonical_rules(&rule) {
            Ok(key) if key.iter().any(|key| !keys.contains(key)) => Some(Ok(rule)),
            Ok(_) => None,
            Err(error) => Some(Err(error)),
        })
        .collect()
}

pub(super) fn clear_release_replies(
    tx: &Transaction<'_>,
    incarnation: &str,
) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE secret_release_receipts SET enc=X'', ciphertext=X'', expires_at_ms=0
         WHERE incarnation=?1 AND expires_at_ms > 0",
        [incarnation],
    )?;
    Ok(())
}

#[cfg(test)]
#[path = "store_secret_edit_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "store_secret_edit_rules_tests.rs"]
mod rules_tests;
