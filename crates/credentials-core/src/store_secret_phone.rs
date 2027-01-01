use super::*;
use crate::agent_secret::{SecretError, SecretScope};
use crate::federation::{ApproverClass, ApproverDevice, ApproverPairing, PhoneProof};
use serde_json::{json, Value};

pub const PHONE_MAPPING_SETTING: &str = "secret.phone_mapping";
pub const MULTI_HOST_SETTING: &str = "secret.multi_host";
pub const BASIC_AUTH_SETTING: &str = "secret.basic_auth";
pub const LOCAL_PROGRAMS_SETTING: &str = "secret.local_programs";
pub const DESKTOP_CONFIRM_SETTING: &str = "secret.desktop_confirm";

#[cfg(test)]
thread_local! {
    static MAPPING_GATE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The audit payload of an extended scope names its stored `scope_json`. Encoding an
/// extended scope always yields it, so a missing value is a store error, never a panic
/// inside the write transaction.
pub(super) fn extended_scope_json(scope_json: &Option<String>) -> rusqlite::Result<&[u8]> {
    scope_json
        .as_deref()
        .map(str::as_bytes)
        .ok_or_else(|| rusqlite_err("extended secret scope has no scope_json"))
}

pub(super) fn multi_host_enabled(conn: &rusqlite::Connection) -> bool {
    setting_enabled(conn, MULTI_HOST_SETTING)
}

/// Whether storing this scope needs the setting for several hosts.
pub(super) fn needs_multi_host(scope: &SecretScope) -> bool {
    !scope.is_flat()
        && !matches!(
            scope,
            SecretScope::LocalProgram { .. } | SecretScope::ProgramsOnly
        )
}

pub(super) fn basic_auth_enabled(conn: &rusqlite::Connection) -> bool {
    setting_enabled(conn, BASIC_AUTH_SETTING)
}

pub(in crate::store) fn local_programs_enabled(conn: &rusqlite::Connection) -> bool {
    setting_enabled(conn, LOCAL_PROGRAMS_SETTING)
}

fn needs_local_programs(scope: &SecretScope) -> bool {
    matches!(
        scope,
        SecretScope::LocalProgram { .. } | SecretScope::ProgramsOnly
    )
}

pub(in crate::store) fn setting_enabled(conn: &rusqlite::Connection, name: &str) -> bool {
    matches!(
        conn.query_row(
            "SELECT value FROM settings WHERE name=?1",
            [name],
            |r| r.get::<_, String>(0),
        ).optional(),
        Ok(Some(value)) if value == "true"
    )
}

/// Read the multi-host setting without taking the writer lease or loading secrets.
pub fn secret_multi_host_status_read_only(path: &std::path::Path) -> Result<String, StoreOpError> {
    feature_status_read_only(path, MULTI_HOST_SETTING)
}

pub fn secret_basic_auth_status_read_only(path: &std::path::Path) -> Result<String, StoreOpError> {
    feature_status_read_only(path, BASIC_AUTH_SETTING)
}

pub fn secret_local_programs_status_read_only(
    path: &std::path::Path,
) -> Result<String, StoreOpError> {
    feature_status_read_only(path, LOCAL_PROGRAMS_SETTING)
}

pub(super) fn feature_status_read_only(
    path: &std::path::Path,
    name: &str,
) -> Result<String, StoreOpError> {
    if !path
        .try_exists()
        .map_err(|e| StoreOpError::Store(e.to_string()))?
    {
        return Ok("off".to_owned());
    }
    let conn =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| StoreOpError::Store(e.to_string()))?;
    let has_settings: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='settings')",
            [],
            |r| r.get(0),
        )
        .map_err(|e| StoreOpError::Store(e.to_string()))?;
    if !has_settings {
        return Ok("off".to_owned());
    }
    Ok(match conn
        .query_row("SELECT value FROM settings WHERE name=?1", [name], |r| {
            r.get::<_, String>(0)
        })
        .optional()
    {
        Ok(None) => "off",
        Ok(Some(v)) if v == "true" => "on",
        Ok(Some(v)) if v == "false" => "off",
        _ => "unreadable",
    }
    .to_owned())
}

pub(in crate::store) fn mapping_gates_from_conn(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<(bool, Option<bool>)> {
    #[cfg(test)]
    MAPPING_GATE_READS.with(|count| count.set(count.get() + 1));
    let (member, phone): (Option<String>, Option<String>) = conn.query_row(
        "SELECT (SELECT value FROM settings WHERE name=?1), (SELECT value FROM settings WHERE name=?2)",
        [crate::federation::MEMBER_MAPPING_SETTING, PHONE_MAPPING_SETTING],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let phone = match phone.as_deref() {
        None | Some("false") => Some(false),
        Some("true") => Some(true),
        _ => None,
    };
    Ok((member.as_deref() == Some("true"), phone))
}

/// Read persisted gates without taking the writer lease or loading any secret material.
pub fn secret_phone_gate_status_read_only(
    path: &std::path::Path,
) -> Result<[String; 2], StoreOpError> {
    let conn =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| StoreOpError::Store(e.to_string()))?;
    let has_settings: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='settings')",
            [],
            |r| r.get(0),
        )
        .map_err(|e| StoreOpError::Store(e.to_string()))?;
    if !has_settings {
        return Ok(["off".to_owned(), "off".to_owned()]);
    }
    Ok(
        ["federation.member_mapping", PHONE_MAPPING_SETTING].map(|name| {
            match conn
                .query_row("SELECT value FROM settings WHERE name=?1", [name], |r| {
                    r.get::<_, String>(0)
                })
                .optional()
            {
                Ok(None) => "off".to_owned(),
                Ok(Some(v)) if v == "true" => "on".to_owned(),
                Ok(Some(v)) if v == "false" => "off".to_owned(),
                _ => "unreadable".to_owned(),
            }
        }),
    )
}

#[derive(Clone)]
pub struct PhoneDeposit {
    pub deposit_id: String,
    pub member_id: String,
    pub name: String,
    pub scope: SecretScope,
    pub enc: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// Grammar has already been checked by the transport before the pairing lookup.
pub enum PhoneOperation {
    Register {
        deposit_pub: Vec<u8>,
        approval_pub: Vec<u8>,
    },
    DepositKeys,
    Deposit(PhoneDeposit),
    KeyDeposit(super::KeyDeposit),
    KeyTakeBack {
        id: String,
        incarnation: String,
        /// Checks the daemon's process-local receipt after the pairing and writer gates.
        eligible: Box<dyn Fn(&str) -> bool + Send + Sync>,
    },
    ConnectedProviders(
        crate::catalog::ProviderCatalog<'static>,
        Vec<String>,
        Option<Vec<String>>,
    ),
    List,
    Approve {
        envelope: Vec<u8>,
        signature: Vec<u8>,
        /// The digests of everything the device signed together with this envelope, if
        /// `signature` is over such a list. The list rules are checked with the signature.
        digests: Option<Vec<String>>,
        card_ref: Option<String>,
    },
    AccessApprove {
        envelope: Vec<u8>,
        signature: Vec<u8>,
    },
    DeleteRequest {
        name: String,
    },
    /// Step 1 of `secret.delete` for another computer's local-program password
    /// (`ck-secret-delete-statement/v3`). `computer` is the listed `fed-computer:` id and
    /// `items` the reviewed sync versions; the target roster is `FleetPageInputs::paired`.
    DeleteElsewhereRequest {
        name: String,
        computer: String,
        items: Vec<SyncResolveCandidate>,
    },
    DeleteCommit {
        envelope: Vec<u8>,
        signature: Vec<u8>,
    },
    Revoke {
        grant_id: String,
    },
    ShownRevoke(ShownRevokeRequest),
    /// `secret.home`: where this account's agent secrets live. It needs a current
    /// pairing, like `secret.list`, but no registered phone keys, because a phone asks it
    /// before it knows which vault to register with.
    Home,
}

impl EncryptedStore {
    /// Read the local-program feature switch without opening any secret record.
    pub fn secret_local_programs_enabled(&self) -> Result<bool, SecretError> {
        self.store
            .with_conn(|conn| Ok(local_programs_enabled(conn)))
            .map_err(|_| SecretError::StoreError)
    }

    pub fn set_secret_multi_host_audited(
        &self,
        enabled: bool,
        ctx: AuditCtx<'_>,
    ) -> Result<bool, StoreOpError> {
        self.set_secret_multi_host_audited_approved(
            enabled,
            ctx,
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
    }

    pub(crate) fn set_secret_multi_host_audited_approved(
        &self,
        enabled: bool,
        ctx: AuditCtx<'_>,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<bool, StoreOpError> {
        self.set_secret_feature_audited(
            MULTI_HOST_SETTING,
            AuditOp::SecretMultiHostSet,
            enabled,
            ctx,
            approval,
        )
    }

    pub fn set_secret_local_programs_audited(
        &self,
        enabled: bool,
        ctx: AuditCtx<'_>,
    ) -> Result<bool, StoreOpError> {
        self.set_secret_local_programs_audited_approved(
            enabled,
            ctx,
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
    }

    pub(crate) fn set_secret_local_programs_audited_approved(
        &self,
        enabled: bool,
        ctx: AuditCtx<'_>,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<bool, StoreOpError> {
        self.set_secret_feature_audited(
            LOCAL_PROGRAMS_SETTING,
            AuditOp::SecretLocalProgramsSet,
            enabled,
            ctx,
            approval,
        )
    }

    pub fn set_secret_basic_auth_audited(
        &self,
        enabled: bool,
        ctx: AuditCtx<'_>,
    ) -> Result<bool, StoreOpError> {
        self.set_secret_basic_auth_audited_approved(
            enabled,
            ctx,
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
    }

    pub(crate) fn set_secret_basic_auth_audited_approved(
        &self,
        enabled: bool,
        ctx: AuditCtx<'_>,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<bool, StoreOpError> {
        self.set_secret_feature_audited(
            BASIC_AUTH_SETTING,
            AuditOp::SecretBasicAuthSet,
            enabled,
            ctx,
            approval,
        )
    }

    pub(super) fn set_secret_feature_audited(
        &self,
        name: &str,
        op: AuditOp,
        enabled: bool,
        ctx: AuditCtx<'_>,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<bool, StoreOpError> {
        self.fenced_write_approved(approval, |tx| {
            let wanted = if enabled { "true" } else { "false" };
            let old: Option<rusqlite::types::Value> = tx.query_row(
                "SELECT value FROM settings WHERE name=?1",
                [name],
                |r| r.get(0),
            ).optional()?;
            if old == Some(rusqlite::types::Value::Text(wanted.to_owned())) {
                return Ok(false);
            }
            // The daemon turns on every unset access switch when it starts, so turning one off
            // must store "false" even when it was never set.
            tx.execute(
                "INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, ?2, ?3) ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated_at_ms=excluded.updated_at_ms",
                rusqlite::params![name, wanted, now_ms()],
            )?;
            let mut payload = Vec::new();
            agent_secret::push_field(&mut payload, wanted.as_bytes());
            append_audit_tx(tx, &self.audit_key, &AuditRecord {
                op,
                credential_id: None,
                payload_hash: Some(hex(&payload_hash(&payload))),
                actor: ctx.actor.to_string(),
                alarm: ctx.alarm,
            })?;
            Ok(true)
        })
    }

    /// Read the persisted gate values for diagnostics, including external store damage.
    pub fn secret_phone_mapping_gates(&self) -> Result<(bool, Option<bool>), StoreOpError> {
        self.store
            .with_conn(mapping_gates_from_conn)
            .map_err(StoreOpError::from)
    }

    /// Read the last committed pair for admission without waiting for SQLite.
    pub fn cached_mapping_gates(&self) -> Option<(bool, Option<bool>)> {
        *self.mapping_gates.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(in crate::store) fn write_mapping_gates<T>(
        &self,
        approval: crate::admin_approval::ApprovalGuard<'_>,
        write: impl FnOnce(&rusqlite::Transaction) -> rusqlite::Result<T>,
    ) -> Result<T, StoreOpError> {
        // Serialize gate writers through publication so a slower writer cannot
        // overwrite the snapshot of a later commit. Readers never take this lock.
        let _writer = self
            .mapping_gate_writes
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        self.fenced_write_after_commit_approved(
            approval,
            |tx| Ok((write(tx)?, mapping_gates_from_conn(tx).ok())),
            |(_, gates)| *self.mapping_gates.lock().unwrap_or_else(|p| p.into_inner()) = *gates,
        )
        .map(|(value, _)| value)
    }

    pub fn secret_phone_mapping(&self) -> Result<bool, StoreOpError> {
        self.store
            .with_conn(|conn| {
                let value: Option<String> = conn
                    .query_row(
                        "SELECT value FROM settings WHERE name = ?1",
                        [PHONE_MAPPING_SETTING],
                        |r| r.get(0),
                    )
                    .optional()?;
                match value.as_deref() {
                    None | Some("false") => Ok(false),
                    Some("true") => Ok(true),
                    _ => Err(rusqlite_err("unreadable phone mapping setting")),
                }
            })
            .map_err(StoreOpError::from)
    }

    pub fn set_secret_phone_mapping_audited(
        &self,
        enabled: bool,
        ctx: AuditCtx<'_>,
    ) -> Result<bool, StoreOpError> {
        self.set_secret_phone_mapping_audited_approved(
            enabled,
            ctx,
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
    }

    pub(crate) fn set_secret_phone_mapping_audited_approved(
        &self,
        enabled: bool,
        ctx: AuditCtx<'_>,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<bool, StoreOpError> {
        self.write_mapping_gates(approval, |tx| {
            let wanted = if enabled { "true" } else { "false" };
            let old: Option<String> = tx.query_row("SELECT value FROM settings WHERE name = ?1", [PHONE_MAPPING_SETTING], |r| r.get(0)).optional()?;
            if old.as_deref() == Some(wanted) { return Ok(false); }
            tx.execute("INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, ?2, ?3) ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated_at_ms=excluded.updated_at_ms", rusqlite::params![PHONE_MAPPING_SETTING, wanted, now_ms()])?;
            let mut payload=Vec::new();
            agent_secret::push_field(&mut payload,wanted.as_bytes());
            append_audit_tx(tx,&self.audit_key,&AuditRecord {op:AuditOp::SecretPhoneGateSet,credential_id:None,payload_hash:Some(hex(&payload_hash(&payload))),actor:ctx.actor.to_string(),alarm:ctx.alarm})?;
            Ok(true)
        })
    }

    pub fn observe_secret_phone(
        &self,
        fingerprint: &str,
        pairing: Option<&str>,
        observed_at_ms: i64,
    ) -> Result<(), StoreOpError> {
        self.fenced_write(|tx| observation(tx, fingerprint, pairing, observed_at_ms))
            .map_err(StoreOpError::from)
    }

    /// Answer `secret.home` without making a phone pairing observation.
    pub fn secret_home_reply(&self) -> Result<Value, SecretError> {
        self.store
            .with_conn(|conn| Ok(super::operator::secret_home_reply_conn(conn)))
            .unwrap_or(Err(SecretError::StoreError))
    }

    /// The module admits only the trusted desktop bind. Neither operation
    /// needs a phone observation, but both must check the home in the writer.
    /// After the switch to fleet permissions every vault serves both, whatever its home.
    pub fn secret_desktop_list(&self, clock: impl FnOnce() -> i64) -> Result<Value, SecretError> {
        self.secret_desktop_list_with(FleetPageInputs::default(), clock)
    }

    /// [`Self::secret_desktop_list`] with what the fleet-mode page needs from the daemon:
    /// this computer's machine id and the targets' latest grant-state reports.
    pub fn secret_desktop_list_with(
        &self,
        page: FleetPageInputs<'_>,
        clock: impl FnOnce() -> i64,
    ) -> Result<Value, SecretError> {
        self.secret_local_list_with(page, clock, false)
    }

    /// Project the desktop list without sweeping grants, retiring shown observations,
    /// or refreshing program places. Expired permissions are filtered by the same SQL
    /// that assembles the ordinary list.
    pub fn secret_desktop_list_snapshot(
        &self,
        page: FleetPageInputs<'_>,
        now: i64,
    ) -> Result<Value, SecretError> {
        self.store
            .with_conn(|conn| {
                let tx = conn.unchecked_transaction()?;
                if let Some(refusal) =
                    super::operator::serving_home_role_conn(&tx).phone_deposit_refusal()
                {
                    return Ok(refusal);
                }
                let mut reply = self.secret_list_rows_tx(&tx, now, page, true)?;
                super::secret_program_places::attach_cached_programs(
                    &tx,
                    page.machine,
                    &mut reply,
                )?;
                self.project_shown_grants(&tx, page, now, &mut reply);
                Ok(Ok(reply))
            })
            .map_err(|_| SecretError::StoreError)?
    }

    pub fn secret_terminal_list_with(
        &self,
        page: FleetPageInputs<'_>,
        clock: impl FnOnce() -> i64,
    ) -> Result<Value, SecretError> {
        self.secret_local_list_with(page, clock, true)
    }

    fn secret_local_list_with(
        &self,
        page: FleetPageInputs<'_>,
        clock: impl FnOnce() -> i64,
        terminal: bool,
    ) -> Result<Value, SecretError> {
        use super::secret_program_places::cached_program_inventory;
        let mut retirement = None;
        let answer = self
            .fenced_write(|tx| {
                if let Some(refusal) =
                    super::operator::serving_home_role_conn(tx).phone_deposit_refusal()
                {
                    if terminal {
                        return Ok(Ok(cached_program_inventory(tx, page.machine)?));
                    }
                    return Ok(refusal);
                }
                let now = clock();
                let mut reply = self.secret_list_tx(tx, now, page)?;
                retirement = self.attach_shown_grants(tx, page, now, &mut reply);
                Ok(Ok(reply))
            })
            .map_err(|_| SecretError::StoreError)?;
        if let (Ok(_), Some(retirement)) = (&answer, retirement) {
            retirement.commit();
        }
        answer
    }

    pub fn secret_desktop_delete_request(
        &self,
        name: &str,
        clock: impl FnOnce() -> i64,
    ) -> Result<Value, SecretError> {
        self.fenced_write(|tx| {
            if let Some(refusal) =
                super::operator::serving_home_role_conn(tx).phone_deposit_refusal()
            {
                return Ok(refusal);
            }
            self.secret_delete_request_tx(tx, name, clock())
        })
        .map_err(|_| SecretError::StoreError)?
    }

    fn secret_list_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        now: i64,
        page: FleetPageInputs<'_>,
    ) -> rusqlite::Result<Value> {
        sweep(tx, &self.audit_key, now)?;
        let mut reply = self.secret_list_rows_tx(tx, now, page, false)?;
        super::secret_program_places::attach_cached_programs(tx, page.machine, &mut reply)?;
        Ok(reply)
    }

    fn secret_list_rows_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        now: i64,
        page: FleetPageInputs<'_>,
        hide_expired_local: bool,
    ) -> rusqlite::Result<Value> {
        let SecretRows {
            mut secrets,
            mut program_secrets,
        } = secret_rows(tx)?;
        let mut inventory =
            sync::inventory_from_snapshot(tx, &self.key, sync::ConflictDomain::Secret)?;
        for row in secrets.iter_mut().chain(&mut program_secrets) {
            if let Some(sync) = row["name"].as_str().and_then(|name| inventory.remove(name)) {
                row["sync"] = json!(sync.live);
                if let Some(conflict) = sync.conflict {
                    row["sync_conflict"] = json!(conflict);
                }
            }
        }
        let mut reply = if crate::store::fleet_records::secrets::permission_mode_is_fleet(tx)? {
            fleet_listing::fleet_list(self, tx, page, now, secrets, hide_expired_local)?
        } else {
            list(tx, now, secrets, hide_expired_local)?
        };
        if let Some(rows) = reply["secrets"].as_array_mut() {
            sync::attach_edit_sync_status(tx, &self.key, page.paired, rows)?;
        }
        if !program_secrets.is_empty() {
            reply["program_secrets"] = Value::Array(program_secrets);
        }
        let elsewhere = sync::elsewhere_from_snapshot(tx, &self.key)?;
        if !elsewhere.is_empty() {
            reply["programs_elsewhere"] = json!(fleet_listing::programs_elsewhere(elsewhere, page));
        }
        self.mark_waiting_computers(tx, &mut reply)?;
        // Phones discover supported deposit forms from the list. A vault that refuses
        // deposits because the secrets live elsewhere refuses this list as well.
        let takes_port_rules = self.takes_port_rules(tx)?;
        let takes_program_keys = local_programs_enabled(tx);
        if (takes_port_rules || takes_program_keys) && self.deposit_keys_tx(tx).is_ok() {
            if takes_port_rules {
                reply["rule_ports"] = json!(true);
            }
            if takes_program_keys {
                reply["program_keys"] = json!(true);
            }
        }
        Ok(reply)
    }

    /// Project the current row on a refused edit without running the list's sweep or
    /// refreshing the saved grant references. A refusal must not change the vault.
    pub fn secret_edit_listed_row(
        &self,
        name: &str,
        machine: Option<&str>,
    ) -> Result<Option<Value>, StoreOpError> {
        Ok(self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let page = FleetPageInputs {
                machine,
                ..FleetPageInputs::default()
            };
            // A refused edit still describes stored grants, including rows not yet swept.
            let mut list = self.secret_list_rows_tx(&tx, now_ms(), page, false)?;
            super::secret_program_places::attach_cached_programs(&tx, machine, &mut list)?;
            Ok(["secrets", "program_secrets"].into_iter().find_map(|rows| {
                list.get_mut(rows)?
                    .as_array_mut()?
                    .iter_mut()
                    .find(|row| row["name"] == name)
                    .map(Value::take)
            }))
        })?)
    }

    /// Name on each listed secret the paired computers whose vault can't read it yet.
    fn mark_waiting_computers(
        &self,
        tx: &rusqlite::Transaction<'_>,
        reply: &mut Value,
    ) -> rusqlite::Result<()> {
        let mut waiting = sync::waiting_computers(tx, &self.key)?;
        for row in listed_rows(reply) {
            if let Some(computers) = row["name"].as_str().and_then(|name| waiting.remove(name)) {
                row["waiting_computers"] = json!(computers);
            }
        }
        Ok(())
    }

    /// Read the approval key for a paired approver without recording an observation.
    /// Check the deadline after acquiring the connection, and never disclose the
    /// vault's home to an unpaired caller.
    pub fn secret_approver_approval_key(
        &self,
        device: ApproverDevice<'_>,
        pairing: Option<&ApproverPairing>,
        before_deadline: impl FnOnce() -> bool,
    ) -> Result<Vec<u8>, Value> {
        self.store
            .with_conn(|conn| {
                if !before_deadline() {
                    return Ok(Err(SecretError::PairingUnavailable.body()));
                }
                let Some(pairing) = pairing else {
                    return Ok(Err(SecretError::PhoneNotRegistered.body()));
                };
                let read = conn.unchecked_transaction()?;
                if let Some(refusal) =
                    super::operator::serving_home_role_conn(&read).phone_deposit_refusal()
                {
                    return Ok(Err(refusal.unwrap_or_else(SecretError::body)));
                }
                Ok(registered_approval_key(&read, device, pairing)?.map_err(SecretError::body))
            })
            .map_err(|_| SecretError::StoreError.body())?
    }

    /// Test whether a current Callosum pairing can answer with its registered key.
    pub fn secret_approver_keys_registered(
        &self,
        device: ApproverDevice<'_>,
        pairing: &ApproverPairing,
    ) -> Result<bool, SecretError> {
        self.store
            .with_conn(|conn| Ok(registered_approval_key(conn, device, pairing)?.is_ok()))
            .map_err(|_| SecretError::StoreError)
    }

    pub fn secret_phone_operation(
        &self,
        fingerprint: &str,
        pairing: Option<&str>,
        observed_at_ms: i64,
        op: &PhoneOperation,
        before_deadline: impl FnOnce() -> bool,
        clock: impl FnOnce() -> i64,
    ) -> Result<Value, SecretError> {
        self.secret_approver_operation(
            ApproverDevice {
                class: ApproverClass::Phone,
                fingerprint,
            },
            pairing
                .map(|id| ApproverPairing {
                    id: id.to_owned(),
                    approval_key_fingerprint: None,
                    phone_proof: PhoneProof::Unreported,
                })
                .as_ref(),
            observed_at_ms,
            op,
            before_deadline,
            clock,
        )
    }

    /// The admission predicate is checked after obtaining the serializing write transaction.
    /// Once admitted, no asynchronous deadline can cancel a partially committed operation.
    pub fn secret_approver_operation(
        &self,
        device: ApproverDevice<'_>,
        pairing: Option<&ApproverPairing>,
        observed_at_ms: i64,
        op: &PhoneOperation,
        before_deadline: impl FnOnce() -> bool,
        clock: impl FnOnce() -> i64,
    ) -> Result<Value, SecretError> {
        self.secret_approver_operation_with_page(
            device,
            pairing,
            observed_at_ms,
            op,
            FleetPageInputs::default(),
            before_deadline,
            clock,
        )
    }

    /// [`Self::secret_approver_operation`] with listing inputs and the target roster
    /// used when preparing a deletion elsewhere. Approving a deletion ignores `page`.
    #[allow(clippy::too_many_arguments)]
    pub fn secret_approver_operation_with_page(
        &self,
        device: ApproverDevice<'_>,
        pairing: Option<&ApproverPairing>,
        observed_at_ms: i64,
        op: &PhoneOperation,
        page: FleetPageInputs<'_>,
        before_deadline: impl FnOnce() -> bool,
        clock: impl FnOnce() -> i64,
    ) -> Result<Value, SecretError> {
        self.secret_approver_operation_with_inputs(
            device,
            pairing,
            observed_at_ms,
            op,
            page,
            None,
            None,
            before_deadline,
            clock,
        )
    }

    /// Return whether this call created a chat bot key, rather than replaying a creation.
    pub fn secret_approver_key_deposit(
        &self,
        device: ApproverDevice<'_>,
        pairing: Option<&ApproverPairing>,
        observed_at_ms: i64,
        deposit: super::KeyDeposit,
        before_deadline: impl FnOnce() -> bool,
        clock: impl FnOnce() -> i64,
    ) -> Result<(Value, bool), SecretError> {
        let mut created = false;
        let reply = self.secret_approver_operation_with_inputs(
            device,
            pairing,
            observed_at_ms,
            &PhoneOperation::KeyDeposit(deposit),
            FleetPageInputs::default(),
            None,
            Some(&mut created),
            before_deadline,
            clock,
        )?;
        Ok((reply, created))
    }

    /// Apply a shown revoke only with the daemon's request-scoped evidence.
    #[allow(clippy::too_many_arguments)]
    pub fn secret_approver_operation_with_shown_revoke(
        &self,
        device: ApproverDevice<'_>,
        pairing: Option<&ApproverPairing>,
        observed_at_ms: i64,
        op: &PhoneOperation,
        machine: Option<&str>,
        evidence: &ShownRevokeEvidence,
        before_deadline: impl FnOnce() -> bool,
        clock: impl FnOnce() -> i64,
    ) -> Result<Value, SecretError> {
        self.secret_approver_operation_with_inputs(
            device,
            pairing,
            observed_at_ms,
            op,
            FleetPageInputs::default(),
            Some((machine, evidence)),
            None,
            before_deadline,
            clock,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn secret_approver_operation_with_inputs(
        &self,
        device: ApproverDevice<'_>,
        pairing: Option<&ApproverPairing>,
        observed_at_ms: i64,
        op: &PhoneOperation,
        page: FleetPageInputs<'_>,
        shown_revoke: Option<(Option<&str>, &ShownRevokeEvidence)>,
        key_created: Option<&mut bool>,
        before_deadline: impl FnOnce() -> bool,
        clock: impl FnOnce() -> i64,
    ) -> Result<Value, SecretError> {
        let fingerprint = device.fingerprint;
        if device.class == ApproverClass::App
            && matches!(
                op,
                PhoneOperation::Deposit(_)
                    | PhoneOperation::KeyDeposit(_)
                    | PhoneOperation::KeyTakeBack { .. }
            )
        {
            return Err(SecretError::NotFound);
        }
        let row_decides_key = device.row_decides_approval_key(pairing);
        let check_key_proof = row_decides_key
            && matches!(
                op,
                PhoneOperation::Register { .. }
                    | PhoneOperation::Approve { .. }
                    | PhoneOperation::AccessApprove { .. }
                    | PhoneOperation::DeleteCommit { .. }
                    | PhoneOperation::DeleteRequest { .. }
                    | PhoneOperation::DeleteElsewhereRequest { .. }
            );
        let mut retirement = None;
        let answer = self.fenced_write_or_rollback(|tx| {
            let apply = || -> rusqlite::Result<Result<Value, SecretError>> {
            let admitted = before_deadline();
            // In fleet mode a secret approval is signed with the device's Connected Devices
            // consent key and checked against the fleet key book, so it needs no phone key
            // registered with this vault. Deposits and signed deletes still do.
            let fleet_approve = matches!(op, PhoneOperation::Approve { .. })
                && crate::store::fleet_records::secrets::permission_mode_is_fleet(tx)?;
            // Disabled local deposits must not update even phone observations. The
            // deposit transaction repeats the gate before consulting replay tombstones.
            if matches!(op, PhoneOperation::Deposit(d) if needs_local_programs(&d.scope)) && !local_programs_enabled(tx) {
                return Ok(Err(SecretError::SecretLocalProgramsDisabled));
            }
            // A vault that refuses the operation based on its role must not change the
            // phone observation. A remote vault can still answer home discovery.
            let role = super::operator::serving_home_role_conn(tx);
            let discovering_remote_home = matches!(op, PhoneOperation::Home)
                && matches!(role, super::operator::SecretHomeRole::Remote { .. });
            let role_refusal = if discovering_remote_home { None } else { role.phone_deposit_refusal() };
            if let (true, None, Some(pairing), PhoneOperation::Register { deposit_pub, approval_pub }) =
                (admitted, &role_refusal, pairing, op)
            {
                // Without an accepted proof of the genuine app, a phone may not store or
                // replace keys. Resending exactly the stored keys changes nothing, so the
                // phone still learns that they are stored. Refuse before the pairing
                // observation below, so a refused registration writes nothing.
                if device.lacks_accepted_proof(pairing)
                    && !stored_keys(tx, fingerprint, &pairing.id)?.is_some_and(
                        |(deposit, approval)| deposit == *deposit_pub && approval == *approval_pub,
                    )
                {
                    return Ok(Err(SecretError::PhoneNotAttested));
                }
            }
            if check_key_proof && role_refusal.is_none() {
                // When the pairing row decides the approval key, refuse unproven signing
                // operations and delete statement requests before writing a pairing
                // observation. Other phone operations still record the pairing lookup even
                // if registration or admission fails.
                if !admitted { return Ok(Err(SecretError::PairingUnavailable)); }
                let Some(pairing) = pairing else { return Ok(Err(SecretError::PhoneNotRegistered)); };
                if let PhoneOperation::Register { approval_pub, .. } = op {
                    if !pairing.proves_approval_key(approval_pub) {
                        return Ok(Err(SecretError::ApprovalKeyUnproven));
                    }
                } else if !fleet_approve {
                    if let Err(error) = registered_approval_key(tx, device, pairing)? {
                        return Ok(Err(error));
                    }
                }
            }
            // Access approval does not update phone observations, even on replay.
            if !matches!(op, PhoneOperation::AccessApprove { .. } | PhoneOperation::DepositKeys) && role_refusal.is_none() {
                observation(tx, fingerprint, pairing.map(|pairing| pairing.id.as_str()), observed_at_ms)?;
            }
            if !admitted { return Ok(Err(SecretError::PairingUnavailable)); }
            let op_now = clock();
            if matches!(op, PhoneOperation::DepositKeys) {
                return Ok(role_refusal.unwrap_or_else(|| self.deposit_keys_tx(tx)));
            }
            let Some(pairing) = pairing else { return Ok(Err(SecretError::PhoneNotRegistered)); };
            if matches!(op, PhoneOperation::Home) {
                return Ok(super::operator::secret_home_reply_conn(tx));
            }
            // Before the switch to fleet permissions, a vault whose secrets live on another
            // member's vault serves no phone op, so a stray phone profile cannot build a
            // second Secrets page here. The refusal names the home and comes before the
            // registration check, so even a phone that never registered here learns where
            // to go. `phone_deposit_refusal`
            // holds the refusal for every phone op, not only deposits. `SecretError`
            // names a code only, while this refusal must also name the home, so the full
            // refusal body is returned as the reply; the transport passes it through
            // unchanged, exactly as it would `SecretError::body()`.
            if let Some(refusal) = role_refusal {
                return Ok(refusal);
            }
            let pairing_id = pairing.id.as_str();
            let keys = stored_keys(tx, fingerprint, pairing_id)?;
            if let PhoneOperation::Register { deposit_pub, approval_pub } = op {
                let actor = device.route_id();
                let target = Some(format!("secret-phone|{fingerprint}"));
                if let Some((deposit, approval)) = keys {
                    if deposit == *deposit_pub && approval == *approval_pub {
                        return Ok(Ok(json!({"status":"already_stored"})));
                    }
                    // Keys can be replaced only when the row decides the approval key, and
                    // the check above then admitted the submitted key. While the row still
                    // proves the stored approval key, neither stored key is replaced, even
                    // if only the deposit key differs.
                    if !row_decides_key || pairing.proves_approval_key(&approval) {
                        return Ok(Err(SecretError::PhoneKeyConflict));
                    }
                    tx.execute("UPDATE secret_phone_keys SET deposit_pub=?3, approval_pub=?4 WHERE fingerprint=?1 AND pairing_id=?2",
                        rusqlite::params![fingerprint,pairing_id,deposit_pub,approval_pub])?;
                    audit(tx, &self.audit_key, AuditOp::SecretPhoneReplace, target, &actor,
                        &[pairing_id.as_bytes(),&approval,deposit_pub,approval_pub])?;
                    return Ok(Ok(json!({"status":"replaced"})));
                }
                tx.execute("INSERT INTO secret_phone_keys (fingerprint,pairing_id,deposit_pub,approval_pub,created_at_ms) VALUES (?1,?2,?3,?4,?5)",
                    rusqlite::params![fingerprint,pairing_id,deposit_pub,approval_pub,op_now])?;
                audit(tx, &self.audit_key, AuditOp::SecretPhoneRegister, target, &actor,
                    &[pairing_id.as_bytes(),deposit_pub,approval_pub])?;
                return Ok(Ok(json!({"status":"stored"})));
            }
            if let (true, PhoneOperation::Approve { envelope, signature, digests, card_ref }) = (fleet_approve, op) {
                let signature = super::desktop::FleetSignature { signature, digests: digests.as_deref(), this_computer: false };
                let authority = super::desktop::ApprovalAuthority::FleetDevice { class: device.class, signature };
                return self.secret_approval_tx(tx, fingerprint, authority, envelope, card_ref.as_deref(), false, op_now);
            }
            let Some((deposit_pub, approval_pub)) = keys else { return Ok(Err(SecretError::PhoneNotRegistered)); };
            let authority = |signature| super::desktop::ApprovalAuthority::Paired { class: device.class, public_key: &approval_pub, signature };
            match op {
                PhoneOperation::Deposit(deposit) => self.deposit_tx(tx, fingerprint, &deposit_pub, deposit, op_now),
                PhoneOperation::KeyDeposit(deposit) => self.key_deposit_tx(tx, fingerprint, &deposit_pub, deposit, op_now, key_created),
                PhoneOperation::KeyTakeBack { id, incarnation, eligible } => {
                    match self.take_back_field_key_tx(tx, id, incarnation, &device.route_id(), || eligible(pairing_id))? {
                        Ok(()) => Ok(Ok(json!({}))),
                        Err(_) => Ok(Err(SecretError::NotFound)),
                    }
                }
                PhoneOperation::ConnectedProviders(catalog, providers, resources) => self.connected_catalog_entries_conn(tx, *catalog, providers, resources.as_deref().unwrap_or_default()).map(|ids| Ok(json!(ids))),
                PhoneOperation::List => {
                    let mut reply = self.secret_list_tx(tx, op_now, page)?;
                    retirement = self.attach_shown_grants(tx, page, op_now, &mut reply);
                    Ok(Ok(reply))
                }
                // A list names its signer by the key's own fingerprint. Before the switch to fleet
                // permissions the envelope names the device by its route instead, so nothing
                // connects the two and a list can't answer.
                PhoneOperation::Approve { digests: Some(_), .. } => Ok(Err(SecretError::ApprovalInvalid)),
                PhoneOperation::Approve { envelope, signature, digests: None, card_ref } => self.secret_approval_tx(tx, fingerprint, authority(signature), envelope, card_ref.as_deref(), false, op_now),
                PhoneOperation::AccessApprove { envelope, signature } => self.access_approval_tx(tx, fingerprint, authority(signature), envelope, op_now),
                PhoneOperation::DeleteCommit { envelope, signature } => self.secret_approval_tx(tx, fingerprint, authority(signature), envelope, None, true, op_now),
                PhoneOperation::DeleteRequest { name } => self.secret_delete_request_tx(tx, name, op_now),
                PhoneOperation::DeleteElsewhereRequest { name, computer, items } => {
                    self.secret_delete_elsewhere_request_tx(
                        tx,
                        name,
                        computer,
                        items,
                        page.paired,
                        op_now,
                    )
                }
                PhoneOperation::Revoke { grant_id } => self.revoke_grant_tx(tx, grant_id, &device.route_id(), op_now, None, None),
                PhoneOperation::ShownRevoke(request) => {
                    let (machine, evidence) = shown_revoke.unzip();
                    self.revoke_shown_grant_tx(tx, request, machine.flatten(), evidence, &device.route_id(), op_now, false)
                }
                PhoneOperation::Register { .. } | PhoneOperation::DepositKeys | PhoneOperation::Home => unreachable!(),
            }
            };
            let result = apply()?;
            Ok(match result {
                // Refusing a new key leaves even the pairing observation unchanged.
                Err(error @ SecretError::UnusableKey(_)) => Err(error),
                Err(error @ SecretError::NotFound) if matches!(op, PhoneOperation::KeyTakeBack { .. }) => Err(error),
                Err(error @ (SecretError::NotFound | SecretError::SyncUpdateNeeded | SecretError::SyncConflictUnresolved | SecretError::StatementOutdated))
                    if matches!(op, PhoneOperation::DeleteCommit { .. }) => Err(error),
                result => Ok(result),
            })
        }).map_err(|_| SecretError::StoreError)?.unwrap_or_else(Err);
        if let (Ok(_), Some(retirement)) = (&answer, retirement) {
            retirement.commit();
        }
        if answer == Err(SecretError::PhoneKeyConflict) {
            // Diagnostics cannot turn the stable conflict reply into a storage error.
            let actor = device.route_id();
            let _ = self.fenced_write(|tx| {
                append_secret_auth_event_tx(
                    tx,
                    &format!("secret-phone|{fingerprint}"),
                    &AuthObservation {
                        kind: crate::audit::AuthEventKind::SecretUseRefusal.as_str(),
                        provider_status: None,
                        detail: Some("phone_key_conflict"),
                        reporter_source: None,
                        principal: Some(AuthEventPrincipal::Phone(&actor)),
                    },
                    None,
                    false,
                )
            });
        }
        answer
    }

    fn deposit_keys_tx(&self, tx: &rusqlite::Transaction<'_>) -> Result<Value, SecretError> {
        let member = self_member(tx)?;
        let record = self
            .secret_deposit_record_conn(tx)
            .map_err(deposit_key_error)?;
        let pem = std::str::from_utf8(record.payload.expose())
            .map_err(|_| SecretError::SecretSetupIncomplete)?;
        let (public, key_id) =
            crate::kem::public_half(pem).map_err(|_| SecretError::SecretSetupIncomplete)?;
        Ok(
            json!({"member_id":member,"keys":[{"state":"current","key_id":key_id,"pub":hex(&public)}]}),
        )
    }

    pub(in crate::store) fn open_replacement_material(
        &self,
        conn: &rusqlite::Connection,
        sender: &[u8],
        deposit: &PhoneDeposit,
        aad: &[u8],
    ) -> Result<agent_secret::SecretMaterial, SecretError> {
        let record = self
            .secret_deposit_record_conn(conn)
            .map_err(deposit_key_error)?;
        let pem = std::str::from_utf8(record.payload.expose())
            .map_err(|_| SecretError::SecretSetupIncomplete)?;
        crate::kem::parse_pkcs8_pem(pem).map_err(|_| SecretError::SecretSetupIncomplete)?;
        open_deposit_material(pem, sender, deposit, aad)
    }

    fn deposit_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        fingerprint: &str,
        sender: &[u8],
        d: &PhoneDeposit,
        now: i64,
    ) -> rusqlite::Result<Result<Value, SecretError>> {
        if needs_local_programs(&d.scope) && !local_programs_enabled(tx) {
            return Ok(Err(SecretError::SecretLocalProgramsDisabled));
        }
        // The caller has already refused the deposit when this vault is not where the
        // secrets live, in this same transaction. After the switch to fleet permissions
        // every vault takes deposits, and the secret sync copies them to the others.
        // All deposit checks use this transaction, including key and member reads. Reading
        // either through a public store method would reacquire the connection lock.
        let prepared = (|| {
            let record = self
                .secret_deposit_record_conn(tx)
                .map_err(deposit_key_error)?;
            let pem = std::str::from_utf8(record.payload.expose())
                .map_err(|_| SecretError::SecretSetupIncomplete)?;
            crate::kem::parse_pkcs8_pem(pem).map_err(|_| SecretError::SecretSetupIncomplete)?;
            let member = self_member(tx)?;
            let aad = agent_secret::deposit_aad(&d.deposit_id, &d.member_id, &d.name, &d.scope)?;
            let digest = hex(&agent_secret::deposit_digest(
                &d.deposit_id,
                &d.enc,
                &d.ciphertext,
                &aad,
            ));
            Ok::<_, SecretError>((record, member, aad, digest))
        })();
        let (record, member, aad, digest) = match prepared {
            Ok(p) => p,
            Err(e) => return Ok(Err(e)),
        };
        if let Some(tombstone) = super::key_deposit::deposit_tombstone(tx, &d.deposit_id)? {
            if tombstone.target != "agent_secret"
                || tombstone.digest != digest
                || tombstone.member != member
            {
                return Ok(Err(SecretError::DepositConflict));
            }
            let live: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM agent_secrets WHERE incarnation=?1)",
                [&tombstone.incarnation],
                |r| r.get(0),
            )?;
            return Ok(if live {
                Ok(json!({"status":"already_stored"}))
            } else {
                Err(SecretError::DepositConflict)
            });
        }
        if needs_multi_host(&d.scope) && !multi_host_enabled(tx) {
            return Ok(Err(SecretError::SecretMultiHostDisabled));
        }
        if d.scope.is_basic_auth() && !basic_auth_enabled(tx) {
            return Ok(Err(SecretError::SecretBasicAuthDisabled));
        }
        if self.port_rule_unsupported(tx, &d.scope)? {
            return Ok(Err(SecretError::SecretPortUnsupported));
        }
        if d.member_id != member {
            return Ok(Err(SecretError::NotFound));
        }
        let pem = std::str::from_utf8(record.payload.expose()).expect("validated stored key");
        let material = match open_deposit_material(pem, sender, d, &aad) {
            Ok(m) => m,
            Err(e) => return Ok(Err(e)),
        };
        if let Err(error) = agent_secret::validate_new_key(&d.name, &d.scope, &material) {
            return Ok(Err(error));
        }
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM agent_secrets WHERE name=?1)",
            [&d.name],
            |r| r.get(0),
        )?;
        if exists {
            return Ok(Err(SecretError::NameExists));
        }
        let mut random = [0u8; 16];
        getrandom::getrandom(&mut random)
            .map_err(|_| rusqlite_err("secret incarnation generation failed"))?;
        let incarnation = hex(&random);
        // Authenticate the sent order before sorting the scope stored in the row and body.
        let scope = match d.scope.canonicalized() {
            Ok(scope) => scope,
            Err(e) => return Ok(Err(e.into())),
        };
        let scope_json = scope
            .scope_json()
            .map_err(|_| rusqlite_err("secret scope encoding failed"))?;
        let blob = agent_secret::seal(&self.key, &incarnation, &d.name, &scope, &material)
            .map_err(|_| rusqlite_err("secret seal failed"))?;
        let (host, prefix, location, origin) = columns(&scope);
        tx.execute("INSERT INTO agent_secrets (name,kind,incarnation,state,host,path_prefix,location,origin,record_version,key_id,envelope,created_at_ms,scope_json) VALUES (?1,?2,?3,'active',?4,?5,?6,?7,1,?8,?9,?10,?11)",
            rusqlite::params![d.name,scope.kind(),incarnation,host,prefix,location,origin,self.key_id.to_hex(),blob,now,scope_json])?;
        crate::store::secret_coverage::seed_rules(tx, &incarnation, &scope)?;
        crate::store::sync::secret_members::start_lineage(tx, &incarnation, &scope)?;
        if matches!(scope, SecretScope::LocalProgram { .. }) {
            local_programs::bind_new_row_tx(tx, &incarnation)?;
        }
        self.sync_local_create_tx(tx, SyncName::Secret(&d.name))?;
        tx.execute("INSERT INTO secret_deposit_tombstones (deposit_id,digest,member_id,incarnation) VALUES (?1,?2,?3,?4)", rusqlite::params![d.deposit_id,digest,member,incarnation])?;
        let mut fields = vec![scope.kind().as_bytes(), incarnation.as_bytes()];
        match &scope {
            SecretScope::ApiKey {
                host,
                path_prefix,
                location,
            } => fields.extend([
                host.as_bytes(),
                path_prefix.as_deref().unwrap_or("").as_bytes(),
                location.as_bytes(),
            ]),
            SecretScope::SiteLogin { origin } => fields.push(origin.as_bytes()),
            SecretScope::ApiKeyRules { location, .. } => {
                fields.extend([extended_scope_json(&scope_json)?, location.as_bytes()])
            }
            SecretScope::ProgramsOnly
            | SecretScope::SiteLoginOrigins { .. }
            | SecretScope::LocalProgram { .. } => fields.push(extended_scope_json(&scope_json)?),
        }
        fields.push(d.deposit_id.as_bytes());
        audit(
            tx,
            &self.audit_key,
            AuditOp::SecretStore,
            Some(format!("secret|{}", d.name)),
            &format!("fed-phone:{fingerprint}"),
            &fields,
        )?;
        Ok(Ok(json!({"status":"stored","incarnation":incarnation})))
    }
}

fn open_deposit_material(
    pem: &str,
    sender: &[u8],
    deposit: &PhoneDeposit,
    aad: &[u8],
) -> Result<agent_secret::SecretMaterial, SecretError> {
    let bytes = crate::kem::open_auth(
        pem,
        sender,
        &deposit.enc,
        &deposit.ciphertext,
        agent_secret::DEPOSIT_INFO,
        aad,
    )
    .map_err(|_| SecretError::NotFound)?;
    let opened = crate::secret::Secret::new(bytes);
    let material = agent_secret::decode_deposit_plaintext(deposit.scope.kind(), &opened)?;
    agent_secret::validate_material_for_scope(&deposit.scope, &material)?;
    Ok(material)
}

/// The deposit and approval keys stored for this device under this pairing.
pub(in crate::store) fn stored_keys(
    conn: &rusqlite::Connection,
    fingerprint: &str,
    pairing_id: &str,
) -> rusqlite::Result<Option<(Vec<u8>, Vec<u8>)>> {
    conn.query_row(
        "SELECT deposit_pub, approval_pub FROM secret_phone_keys WHERE fingerprint=?1 AND pairing_id=?2",
        rusqlite::params![fingerprint, pairing_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
}

/// The approval key stored for this pairing. When the pairing row decides the key, the
/// row must also still prove it.
fn registered_approval_key(
    conn: &rusqlite::Connection,
    device: ApproverDevice<'_>,
    pairing: &ApproverPairing,
) -> rusqlite::Result<Result<Vec<u8>, SecretError>> {
    let row_decides_key = device.row_decides_approval_key(Some(pairing));
    if row_decides_key && pairing.approval_key_fingerprint.is_none() {
        return Ok(Err(SecretError::ApprovalKeyUnproven));
    }
    let key = stored_keys(conn, device.fingerprint, &pairing.id)?.map(|(_, approval)| approval);
    Ok(match key {
        Some(key) if !row_decides_key || pairing.proves_approval_key(&key) => Ok(key),
        Some(_) => Err(SecretError::ApprovalKeyUnproven),
        None => Err(SecretError::PhoneNotRegistered),
    })
}

/// Build the shared role fields for `secret.home`. If the role is unknown,
/// return a refusal rather than letting either app mistake a broken setup for a home.
pub(super) fn home_reply(role: super::operator::SecretHomeRole) -> Result<Value, SecretError> {
    use super::operator::SecretHomeRole;
    match role {
        SecretHomeRole::Single => Ok(json!({"home":true,"home_member_id":null})),
        SecretHomeRole::Home { self_member } => {
            Ok(json!({"home":true,"home_member_id":self_member}))
        }
        SecretHomeRole::Remote { home_member } => {
            Ok(json!({"home":false,"home_member_id":home_member}))
        }
        other => other
            .phone_deposit_refusal()
            .unwrap_or(Err(SecretError::StoreError)),
    }
}

pub(in crate::store) fn deposit_key_error(error: StoreOpError) -> SecretError {
    match error {
        StoreOpError::SecretSetupIncomplete => SecretError::SecretSetupIncomplete,
        _ => SecretError::StoreError,
    }
}

pub(in crate::store) fn self_member(conn: &rusqlite::Connection) -> Result<String, SecretError> {
    conn.query_row(
        "SELECT value FROM settings WHERE name='federation.self_member'",
        [],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .map_err(|_| SecretError::StoreError)?
    .filter(|m| crate::federation::valid_member_id(m))
    .ok_or(SecretError::SecretSetupIncomplete)
}

fn observation(
    tx: &rusqlite::Transaction<'_>,
    fp: &str,
    pairing: Option<&str>,
    now: i64,
) -> rusqlite::Result<()> {
    tx.execute("INSERT INTO secret_phone_observations (fingerprint,pairing_id,observed_at_ms) VALUES (?1,?2,?3) ON CONFLICT(fingerprint) DO UPDATE SET pairing_id=excluded.pairing_id,observed_at_ms=excluded.observed_at_ms WHERE excluded.observed_at_ms >= secret_phone_observations.observed_at_ms", rusqlite::params![fp,pairing,now])?;
    Ok(())
}

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(in crate::store) fn columns(
    scope: &SecretScope,
) -> (Option<&str>, Option<&str>, Option<&str>, Option<&str>) {
    match scope {
        SecretScope::ApiKey {
            host,
            path_prefix,
            location,
        } => (Some(host), path_prefix.as_deref(), Some(location), None),
        SecretScope::SiteLogin { origin } => (None, None, None, Some(origin)),
        SecretScope::ApiKeyRules { location, .. } => (None, None, Some(location), None),
        SecretScope::ProgramsOnly
        | SecretScope::SiteLoginOrigins { .. }
        | SecretScope::LocalProgram { .. } => (None, None, None, None),
    }
}

pub(in crate::store) fn audit(
    tx: &rusqlite::Transaction<'_>,
    key: &[u8; 32],
    op: AuditOp,
    target: Option<String>,
    actor: &str,
    fields: &[&[u8]],
) -> rusqlite::Result<()> {
    let mut payload = Vec::new();
    for field in fields {
        agent_secret::push_field(&mut payload, field);
    }
    append_audit_tx(
        tx,
        key,
        &AuditRecord {
            op,
            credential_id: target,
            payload_hash: Some(hex(&payload_hash(&payload))),
            actor: actor.to_owned(),
            alarm: None,
        },
    )?;
    Ok(())
}

pub(super) fn sweep(
    tx: &rusqlite::Transaction<'_>,
    key: &[u8; 32],
    now: i64,
) -> rusqlite::Result<()> {
    let expired = tx.prepare("SELECT grant_id,secret_name,incarnation,expires_at_ms FROM secret_grants WHERE duration != 'permanent' AND expires_at_ms <= ?1")?.query_map([now], |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,super::get_sql_uint::<u64>(r, 3)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
    for (id, name, incarnation, expiry) in expired {
        tx.execute("DELETE FROM secret_grants WHERE grant_id=?1", [&id])?;
        audit(
            tx,
            key,
            AuditOp::SecretGrantExpire,
            Some(use_secret::secret_subject(&name)),
            "vault",
            &[id.as_bytes(), incarnation.as_bytes(), &expiry.to_le_bytes()],
        )?;
    }
    sweep_release_receipts(tx, now)
}

/// Delete release receipts that can no longer answer a retry. This only reclaims
/// space: a receipt lookup compares `expires_at_ms` with its own clock and never
/// relies on this having run.
pub(super) fn sweep_release_receipts(
    tx: &rusqlite::Transaction<'_>,
    now: i64,
) -> rusqlite::Result<()> {
    // Keep the nonce spent after discarding the sealed payload. Zero expiry
    // keeps spent markers out of the indexed range for later sweeps.
    tx.execute(
        "UPDATE secret_release_receipts SET enc=X'', ciphertext=X'', expires_at_ms=0 \
             WHERE expires_at_ms > 0 AND expires_at_ms <= ?1",
        [now],
    )?;
    Ok(())
}

/// Listings expose only the approved program/use/target, not a once grant's command
/// or the SSH key identity stored alongside it.
pub(super) fn listing_local_use(raw: &str) -> rusqlite::Result<Value> {
    let value: Value =
        serde_json::from_str(raw).map_err(|_| rusqlite_err("invalid stored local use"))?;
    let field = |name| {
        value
            .get(name)
            .cloned()
            .ok_or_else(|| rusqlite_err("invalid stored local use"))
    };
    Ok(json!({"program":field("program")?,"use":field("use")?,"target":field("target")?}))
}

fn listed_agent_grant(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let duration: String = r.get(5)?;
    // Keep `agent_id` present even when the grant has no agent.
    let mut grant = json!({"grant_id":r.get::<_,String>(0)?,"scope":{"owner":r.get::<_,String>(1)?,"kind":r.get::<_,String>(2)?,"ref":r.get::<_,String>(3)?},"coverage":r.get::<_,String>(4)?,"duration":duration,"agent_id":r.get::<_,Option<String>>(8)?});
    if duration != "permanent" {
        grant["expires_at_ms"] = json!(r.get::<_, i64>(6)?);
    }
    if let Some(last) = r.get::<_, Option<i64>>(7)? {
        grant["last_use_ms"] = json!(last);
    }
    if let Some(raw) = r.get::<_, Option<String>>(9)? {
        grant["local_use"] = listing_local_use(&raw)?;
    }
    Ok(grant)
}

#[derive(Default)]
struct SecretRows {
    secrets: Vec<Value>,
    program_secrets: Vec<Value>,
}

fn listed_rows(reply: &mut Value) -> impl Iterator<Item = &mut Value> {
    reply
        .as_object_mut()
        .expect("secret list object")
        .iter_mut()
        .filter(|(key, _)| matches!(key.as_str(), "secrets" | "program_secrets"))
        .flat_map(|(_, rows)| rows.as_array_mut().expect("secret rows"))
}

/// Members shared by both listing modes, ordered by name. Program-only keys have no
/// website or grants; older clients must not find them in the existing `secrets` array.
fn secret_rows(tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<SecretRows> {
    let local_only = super::this_computer_only::secret_names(tx)?;
    let mut moved = BTreeSet::new();
    for row in local_programs::rows(tx)? {
        if local_programs::of_another_computer(tx, &row.incarnation)? {
            moved.insert(row.incarnation);
        }
    }
    let mut stmt = tx.prepare("SELECT name,kind,incarnation,state,host,path_prefix,location,origin,scope_json,revision FROM agent_secrets ORDER BY name")?;
    let rows = stmt.query_map([], |r| {
        let mut value = json!({"name":r.get::<_,String>(0)?,"kind":r.get::<_,String>(1)?,"incarnation":r.get::<_,String>(2)?,"state":r.get::<_,String>(3)?,"revision":super::get_sql_uint::<u64>(r, 9)?});
        let kind: String = r.get(1)?;
        let [host, path_prefix, location, origin, scope_json] =
            [4, 5, 6, 7, 8].map(|index| r.get::<_, Option<String>>(index));
        let (host, path_prefix, location, origin, scope_json) =
            (host?, path_prefix?, location?, origin?, scope_json?);
        let columns = [&host, &path_prefix, &location, &origin, &scope_json].map(Option::as_deref);
        let [host, path_prefix, location, origin, scope_json] = columns;
        let scope = SecretScope::from_columns(&kind, host, path_prefix, location, origin, scope_json);
        // An address that isn't allowed any more must not take the list away from the other
        // secrets. The person still sees the row, learns why it can't be used, and can
        // delete it.
        let refused = SecretScope::address_refused(
            &kind, host, path_prefix, location, origin, scope_json,
        );
        if refused {
            value["state"] = json!("corrupt");
            value["unusable_reason"] = json!("address_refused");
        }
        if value["incarnation"].as_str().is_some_and(|id| moved.contains(id)) {
            value["state"] = json!("corrupt");
            value["unusable_reason"] = json!("other_computer");
        }
        let programs_only = matches!(scope, Ok(SecretScope::ProgramsOnly));
        match scope {
            Err(_) if scope_json.is_some() && !refused => {
                return Err(rusqlite_err("invalid stored secret scope"));
            }
            Ok(SecretScope::ProgramsOnly) => {}
            Ok(scope) if scope_json.is_some() => {
                let flat = scope.is_flat();
                let Value::Object(fields) = scope.use_fields() else {
                    return Err(rusqlite_err("invalid secret scope fields"));
                };
                for (key, field) in fields {
                    // A flat row leaves the prefix out when it covers every path.
                    if !(flat && key == "path_prefix" && field == "") {
                        value[key] = field;
                    }
                }
            }
            _ if scope_json.is_none() => {
                let columns = [
                    ("host", host), ("path_prefix", path_prefix), ("location", location), ("origin", origin),
                ];
                for (key, text) in columns {
                    if let Some(text) = text { value[key] = json!(text); }
                }
            }
            _ => {}
        }
        // Present only on a marked secret, never `false`, so unmarked rows keep the
        // bytes they had before the mark existed.
        if local_only.contains(value["name"].as_str().expect("secret name")) {
            value["this_computer_only"] = json!(true);
        }
        Ok((programs_only, value))
    })?;
    let mut secrets = SecretRows::default();
    for row in rows {
        let (programs_only, value) = row?;
        if programs_only {
            secrets.program_secrets.push(value);
        } else {
            secrets.secrets.push(value);
        }
    }
    Ok(secrets)
}

fn list(
    tx: &rusqlite::Transaction<'_>,
    now: i64,
    mut secrets: Vec<Value>,
    hide_expired_local: bool,
) -> rusqlite::Result<Value> {
    use super::{fleet_records::secrets::secret_scope, secret_coverage};
    let mut grants = tx.prepare("SELECT grant_id,scope_owner,scope_kind,scope_ref,coverage,duration,expires_at_ms,last_use_ms,agent_id,local_use,settlement_destination,covered,asking_member_id='' AND (duration='permanent' OR expires_at_ms>?2) FROM secret_grants WHERE incarnation=?1 AND (NOT ?3 OR duration='permanent' OR expires_at_ms>?2) ORDER BY grant_id")?;
    let mut flows = tx.prepare("SELECT grant_id,flow_id,flow_version,flow_install_id,methods,last_use_ms,destination,covered,asking_member_id='' FROM secret_flow_grants WHERE incarnation=?1 ORDER BY grant_id")?;
    for secret in &mut secrets {
        let (mut permissions, mut automations) = (0, 0);
        let incarnation = secret["incarnation"]
            .as_str()
            .expect("incarnation")
            .to_owned();
        let live =
            secret_scope(tx, secret["name"].as_str().expect("name"))?.map(|(_, scope)| scope);
        secret["grants"] = Value::Array(
            grants
                .query_map(
                    rusqlite::params![incarnation, now, hide_expired_local],
                    |row| {
                        let mut grant = listed_agent_grant(row)?;
                        if let Some(live) = &live {
                            let destination: Option<String> = row.get(10)?;
                            let covered = secret_coverage::covered_column(row, 11)?;
                            let view = secret_coverage::listed_local(
                                tx,
                                &incarnation,
                                live,
                                destination.as_deref(),
                                covered.as_deref(),
                            )?;
                            if let Some(covers) = view.covers(live, None) {
                                grant["covers"] = covers;
                            }
                            permissions += usize::from(view.any() && row.get(12)?);
                        }
                        Ok(grant)
                    },
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?,
        );
        // A flow grant answers a different question: "which installed flow version may
        // use this?" It therefore names its flow instead of an asking scope, has no
        // coverage and never expires, and carries `methods` only for an API key.
        let flow_grants = flows.query_map([&incarnation], |r| {
            let methods: Option<String> = r.get(4)?;
            let mut grant = json!({"grant_id":r.get::<_,String>(0)?,"flow":{"flow_id":r.get::<_,String>(1)?,"version":super::get_sql_uint::<u64>(r, 2)?,"install_id":r.get::<_,String>(3)?},"duration":"version"});
            if let Some(methods) = methods {
                grant["methods"] = serde_json::from_str(&methods).map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(e))
                })?;
            }
            if let Some(last)=r.get::<_,Option<i64>>(5)? { grant["last_use_ms"]=json!(last); }
            if let Some(live) = &live {
                let destination: Option<String> = r.get(6)?;
                let covered = secret_coverage::covered_column(r, 7)?;
                let view = secret_coverage::listed_local(tx, &incarnation, live, destination.as_deref(), covered.as_deref())?;
                if let Some(covers) = view.covers(live, grant.get("methods")) {
                    grant["covers"] = covers;
                }
                automations += usize::from(view.any() && r.get(8)?);
            }
            Ok(grant)
        })?.collect::<rusqlite::Result<Vec<_>>>()?;
        secret["flow_grants"] = Value::Array(flow_grants);
        secret["edit_keeps"] = json!({"permissions": permissions, "automations": automations});
    }
    let mut ssh_keys: Vec<Value> = Vec::new();
    let mut stmt = tx.prepare("SELECT grant_id,scope_owner,scope_kind,scope_ref,coverage,duration,expires_at_ms,last_use_ms,agent_id,local_use,secret_name,incarnation FROM secret_grants WHERE secret_name GLOB 'signing:*' AND local_use IS NOT NULL AND (NOT ?2 OR duration='permanent' OR expires_at_ms>?1) ORDER BY secret_name,grant_id")?;
    let rows = stmt.query_map(rusqlite::params![now, hide_expired_local], |r| {
        let raw: String = r.get(9)?;
        let local: Value =
            serde_json::from_str(&raw).map_err(|_| rusqlite_err("invalid stored local use"))?;
        let fingerprint = local["key"]["fingerprint"]
            .as_str()
            .ok_or_else(|| rusqlite_err("missing SSH grant fingerprint"))?
            .to_owned();
        Ok((
            r.get::<_, String>(10)?,
            r.get::<_, String>(11)?,
            fingerprint,
            listed_agent_grant(r)?,
        ))
    })?;
    for row in rows {
        let (id, incarnation, fingerprint, grant) = row?;
        if ssh_keys.last().is_none_or(|key| key["credential_id"] != id) {
            ssh_keys.push(json!({"credential_id":id,"incarnation":incarnation,"fingerprint":fingerprint,"grants":[]}));
        }
        ssh_keys.last_mut().expect("SSH key group")["grants"]
            .as_array_mut()
            .expect("grants array")
            .push(grant);
    }
    let mut reply = json!({"secrets":secrets});
    if !ssh_keys.is_empty() {
        reply["ssh_keys"] = json!(ssh_keys);
    }
    Ok(reply)
}

#[cfg(test)]
#[path = "store_secret_phone_tests.rs"]
mod tests;

#[path = "store_secret_fleet_listing.rs"]
mod fleet_listing;
pub use fleet_listing::FleetPageInputs;

#[cfg(test)]
#[path = "store_secret_fleet_page_tests.rs"]
mod fleet_page_tests;

#[cfg(test)]
mod sync_tests {
    use super::*;
    use crate::store::sync_local::tests::{count, item_meta, stop_audit};

    #[test]
    fn phone_deposit_commits_one_sync_item_and_rolls_it_back_on_failure() {
        let (_root, store) = crate::store::taxonomy_tests::rig("phone-sync-atomic", 57);
        store.ensure_secret_deposit_key().unwrap();
        let member = "fed-computer:22222222222222222222222222222222";
        store
            .set_federation_self_member_audited(member, AuditCtx::admin(AuditOp::FederationSelfSet))
            .unwrap();
        let scope = SecretScope::ApiKey {
            host: "x.test".into(),
            path_prefix: None,
            location: "authorization_bearer".into(),
        };
        let deposit_id = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        let name = "phone-sync";
        let aad = agent_secret::deposit_aad(deposit_id, member, name, &scope).unwrap();
        let material = agent_secret::SecretMaterial::ApiKey(crate::secret::Secret::new(
            b"fixture-service-key".to_vec(),
        ));
        let plaintext = agent_secret::deposit_plaintext(&material);
        let sender = crate::kem::generate_key().unwrap();
        let (sender_pub, _) = crate::kem::public_half(&sender).unwrap();
        let vault_pub = store.secret_deposit_public_key().unwrap().public_key;
        let (enc, ciphertext) = crate::kem::seal_auth(
            &sender,
            &vault_pub,
            plaintext.expose(),
            agent_secret::DEPOSIT_INFO,
            &aad,
        )
        .unwrap();
        let deposit = PhoneDeposit {
            deposit_id: deposit_id.into(),
            member_id: member.into(),
            name: name.into(),
            scope,
            enc,
            ciphertext,
        };
        let write = || {
            store.fenced_write(|tx| {
                store.deposit_tx(
                    tx,
                    "11111111111111111111111111111111",
                    &sender_pub,
                    &deposit,
                    1000,
                )
            })
        };

        stop_audit(&store, true);
        assert!(write().is_err());
        assert_eq!(count(&store, "agent_secrets"), 0);
        assert_eq!(count(&store, "sync_owned_items"), 0);
        assert_eq!(count(&store, "secret_deposit_tombstones"), 0);
        stop_audit(&store, false);
        assert_eq!(write().unwrap().unwrap()["status"], "stored");
        assert_eq!(count(&store, "agent_secrets"), 1);
        let item = item_meta(&store, SyncName::Secret(name)).unwrap();
        assert_eq!(item.1, 1);
        assert_eq!(write().unwrap().unwrap()["status"], "already_stored");
        assert_eq!(item_meta(&store, SyncName::Secret(name)), Some(item));
    }
}
