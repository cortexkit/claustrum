//! Prepare the secrets switch's re-approval records and check the reviewed baseline.
//!
//! Each vault inventories its own legacy grants and prepares one record per mappable
//! permission, addressed to this computer alone, for a card it files after its commit. The
//! records are prepared while the vault still forwards; the guard holds their containers
//! with no authority until the switch commits and catches up.

use serde_json::{json, Value};

use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine as _};

use super::{
    AgentPermissionDuration, BuiltSecretPermission, CredentialPermissionDestination,
    FleetRecordGuard, SecretPermissionInput,
};
use crate::store::fleet_records::{
    secret_switch::{changed_grant_ids, BaselineRecord, SwitchBaseline, SwitchItem, SwitchPlan},
    FleetRecordTransaction, SecretSwitchDataStep, SecretSwitchRefusal, SwitchInventoryEntry,
    SwitchRole, VerifiedHead,
};
use crate::{audit::SecretSwitchStart, EncryptedStore, StoreOpError};

/// The most records one batch grant card carries.
pub const MAX_SWITCH_CARD_RECORDS: usize = 32;
/// The most permissions, the rows of all its records together, that Approvals takes on one
/// batch grant card.
pub const MAX_SWITCH_CARD_ROWS: usize = 64;
/// The most bytes the payloads of a batch grant card may have together.
pub(super) const MAX_SWITCH_CARD_PAYLOAD_BYTES: usize = 256 * 1024;

/// What a switch run prepared, for the command to show before the operator confirms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretSwitchPreparation {
    pub run_id: String,
    pub role: SwitchRole,
    /// Every qualifying grant in inventory order. Mapped entries are on the card in this
    /// order; the command prints each unmappable one as `permission_unmappable`.
    pub entries: Vec<SwitchInventoryEntry>,
    pub card: SwitchCard,
}

/// The card the vault files after its commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchCard {
    /// No permission maps, so no card is filed.
    None,
    /// One record, filed as an ordinary grant card.
    Single { deadline_ms: i64 },
    /// Two to 32 records, filed as one batch grant card.
    Batch { records: usize, deadline_ms: i64 },
}

impl SecretSwitchPreparation {
    /// Each grant left off the card, with the reason it could not become a fleet row.
    pub fn unmappable(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries
            .iter()
            .filter_map(|entry| match &entry.outcome {
                crate::store::fleet_records::SwitchOutcome::Unmappable { reason } => {
                    Some((entry.grant_id.as_str(), reason.as_str()))
                }
                crate::store::fleet_records::SwitchOutcome::Mapped { .. } => None,
            })
    }
}

/// What a switch run would prepare, from [`FleetRecordGuard::plan_secret_switch`]: the same
/// inventory, mapping and card as a preparation now, with nothing written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretSwitchPlan {
    pub role: SwitchRole,
    /// Every qualifying grant in inventory order; mapped entries are the card's rows.
    pub entries: Vec<SwitchInventoryEntry>,
    pub card: SwitchCard,
}

/// The inventory a run is built from, read and mapped in the caller's transaction.
struct SwitchDraft {
    role: SwitchRole,
    fleet: String,
    inventory: Vec<(SwitchItem, Option<BuiltSecretPermission>)>,
    card: SwitchCard,
}

/// The card for the built records: none, one ordinary card, or one batch card, due by the
/// earliest record deadline.
fn switch_card<'a>(built: impl Iterator<Item = &'a BuiltSecretPermission>) -> SwitchCard {
    let (records, deadline_ms) = built.fold((0, None::<i64>), |(count, earliest), record| {
        let deadline = earliest.map_or(record.deliver_until_ms, |earliest| {
            earliest.min(record.deliver_until_ms)
        });
        (count + 1, Some(deadline))
    });
    match (records, deadline_ms) {
        (1, Some(deadline_ms)) => SwitchCard::Single { deadline_ms },
        (records, Some(deadline_ms)) => SwitchCard::Batch {
            records,
            deadline_ms,
        },
        (_, None) => SwitchCard::None,
    }
}

/// The consent request for these records and payloads: none, an ordinary grant card or a batch grant
/// card. There is no `expires_in_ms`: Approvals expires the card at the earliest record
/// `deliver_until_ms`, and a lifetime computed on this clock could land past that deadline on
/// Approvals' clock, which Approvals refuses.
pub(crate) fn card_request<'a>(
    dedup_key: &str,
    records: impl Iterator<Item = (&'a [u8], &'a [u8])>,
) -> Option<Value> {
    let mut entries: Vec<Value> = records
        .map(|(record, payload)| {
            json!({
                "record_b64url": BASE64_URL_SAFE_NO_PAD.encode(record),
                "payload_b64url": BASE64_URL_SAFE_NO_PAD.encode(payload),
            })
        })
        .collect();
    let grant = match entries.len() {
        0 => return None,
        1 => entries.remove(0),
        _ => json!({"records": entries}),
    };
    Some(json!({"kind": "grant", "dedup_key": dedup_key, "grant": grant}))
}

impl FleetRecordGuard {
    /// Inventory this vault's legacy grants, map them with the verified heads, and build an
    /// unsaved record for each mappable one. A mapped grant whose record cannot be built is
    /// left off the card, so preparation and the commit's check map every row alike.
    fn switch_inventory(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        fleet: &str,
        heads: &[VerifiedHead],
        now: i64,
    ) -> rusqlite::Result<Vec<(SwitchItem, Option<BuiltSecretPermission>)>> {
        let items = tx.secret_switch_inventory(self.secret_catalog(), heads, self.machine_id())?;
        let ports = tx.takes_port_rules()?;
        Ok(items
            .into_iter()
            .map(|mut item| {
                let built = item.plan.as_ref().map(|plan| match plan {
                    // Approvals would refuse the whole switch card for one such row.
                    SwitchPlan::Agent { scope, .. } | SwitchPlan::FlowSecret { scope, .. }
                        if scope.names_port_or_address() && !ports =>
                    {
                        Err(crate::agent_secret::SecretError::SecretPortUnsupported)
                    }
                    plan => self.build_switch_record(fleet, now, plan, None),
                });
                match built {
                    Some(Ok(record)) => (item, Some(record)),
                    Some(Err(_)) => {
                        item.unmap("invalid_destination");
                        (item, None)
                    }
                    None => (item, None),
                }
            })
            .collect())
    }

    pub(super) fn build_switch_record(
        &self,
        fleet: &str,
        now: i64,
        plan: &SwitchPlan,
        ends_at_ms: Option<i64>,
    ) -> Result<BuiltSecretPermission, crate::agent_secret::SecretError> {
        let input = match plan {
            SwitchPlan::Agent {
                name,
                agent_id,
                workers,
                scope,
                ..
            } => SecretPermissionInput::Agent {
                name,
                agent_id,
                duration: AgentPermissionDuration::Permanent { workers: *workers },
                destination: scope,
                sign_in: false,
            },
            SwitchPlan::FlowSecret {
                name,
                flow,
                scope,
                methods,
                ..
            } => SecretPermissionInput::FlowSecret {
                name,
                flow,
                destination: scope,
                methods: methods.as_deref(),
            },
            SwitchPlan::FlowCredential {
                flow,
                pin,
                host,
                path_prefix,
                location,
                methods,
                ..
            } => SecretPermissionInput::FlowCredential {
                credential_id: &pin.id,
                flow,
                destination: CredentialPermissionDestination {
                    host,
                    path_prefix,
                    location,
                },
                methods,
            },
        };
        self.build_kept_secret_permission(fleet, now, ends_at_ms, input)
    }

    /// Read the mode, role, current fleet and inventory, and map and build every record a
    /// run would prepare, refusing as preparation does. Reads only.
    fn draft_secret_switch(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        now: i64,
        heads: &[VerifiedHead],
    ) -> rusqlite::Result<Result<SwitchDraft, SecretSwitchRefusal>> {
        if tx.permission_mode_is_fleet()? {
            return Ok(Err(SecretSwitchRefusal::AlreadySwitched));
        }
        let role = match tx.secret_switch_role() {
            Ok(role) => role,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let fleet = tx.current_fleet()?;
        let inventory = self.switch_inventory(tx, &fleet, heads, now)?;
        let card = switch_card(inventory.iter().filter_map(|(_, built)| built.as_ref()));
        let mappable = match card {
            SwitchCard::None => 0,
            SwitchCard::Single { .. } => 1,
            SwitchCard::Batch { records, .. } => records,
        };
        if mappable > MAX_SWITCH_CARD_RECORDS {
            return Ok(Err(SecretSwitchRefusal::BatchTooLarge { mappable }));
        }
        if mappable > 0 && (fleet.is_empty() || tx.computer_was_removed()?) {
            return Ok(Err(SecretSwitchRefusal::NoCurrentFleet));
        }
        Ok(Ok(SwitchDraft {
            role,
            fleet,
            inventory,
            card,
        }))
    }

    /// What `prepare_secret_switch` would prepare now, for the command's dry run: the same
    /// checks, inventory, mapping and card, in a transaction that is never committed, so
    /// nothing is prepared, recorded or discarded.
    pub fn plan_secret_switch(
        &self,
        store: &EncryptedStore,
        now: i64,
        heads: &[VerifiedHead],
    ) -> Result<Result<SecretSwitchPlan, SecretSwitchRefusal>, StoreOpError> {
        store.with_fleet_record_read(|tx| {
            Ok(self
                .draft_secret_switch(tx, now, heads)?
                .map(|draft| SecretSwitchPlan {
                    role: draft.role,
                    entries: draft
                        .inventory
                        .into_iter()
                        .map(|(item, _)| item.entry)
                        .collect(),
                    card: draft.card,
                }))
        })
    }

    /// Discard every uncommitted switch run and its prepared records, in a transaction of
    /// its own. A command whose commit refused for a reason that leaves the run open calls
    /// this so a refused switch leaves nothing prepared. Returns the discarded run ids.
    pub fn discard_open_secret_switch_runs(
        &self,
        store: &EncryptedStore,
        now: u64,
    ) -> Result<Vec<String>, StoreOpError> {
        store.with_fleet_record_transaction_at(
            || now,
            |tx, now| tx.reset_open_secret_switch_runs(now),
        )
    }

    /// Start a switch run: inventory, map, prepare and record the baseline in one
    /// transaction, and keep the card body to file after the commit. Any earlier uncommitted
    /// run is discarded first, so a rerun prepares fresh records. A refusal writes nothing.
    ///
    /// `heads` is the live head set the command read from `agent.fleet_identity`; an agent
    /// permission maps only if its stored `agent_id` is one of them.
    pub fn prepare_secret_switch(
        &self,
        store: &EncryptedStore,
        now: i64,
        heads: &[VerifiedHead],
    ) -> Result<Result<SecretSwitchPreparation, SecretSwitchRefusal>, StoreOpError> {
        let now_unsigned = u64::try_from(now)
            .map_err(|_| StoreOpError::Store("switch preparation time is negative".into()))?;
        store.with_fleet_record_transaction_at(
            || now_unsigned,
            |tx, now| self.prepare_secret_switch_in(tx, now, heads),
        )
    }

    /// [`Self::prepare_secret_switch`] for a command that nobody waits for after some time.
    ///
    /// The transaction can wait long for the store. So `clock` is asked only when it has
    /// begun and before anything is written: for the time now, or `None` when it is too late.
    /// Then nothing is prepared and no earlier run is discarded, and the result is `None`.
    #[allow(clippy::type_complexity)]
    pub fn prepare_secret_switch_in_time(
        &self,
        store: &EncryptedStore,
        clock: impl FnOnce() -> Option<u64>,
        heads: &[VerifiedHead],
    ) -> Result<Option<Result<SecretSwitchPreparation, SecretSwitchRefusal>>, StoreOpError> {
        store.with_fleet_record_transaction(|tx| {
            clock()
                .map(|now| self.prepare_secret_switch_in(tx, now, heads))
                .transpose()
        })
    }

    /// [`Self::prepare_secret_switch`] inside the caller's transaction.
    pub(super) fn prepare_secret_switch_in(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        now: u64,
        heads: &[VerifiedHead],
    ) -> rusqlite::Result<Result<SecretSwitchPreparation, SecretSwitchRefusal>> {
        let now_signed = i64::try_from(now).map_err(|_| rusqlite::Error::InvalidQuery)?;
        let SwitchDraft {
            role,
            fleet,
            inventory,
            card,
        } = match self.draft_secret_switch(tx, now_signed, heads)? {
            Ok(draft) => draft,
            Err(refusal) => return Ok(Err(refusal)),
        };
        tx.reset_open_secret_switch_runs(now)?;
        let run_id = super::fixed_ids::record_id()
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        let mut entries = Vec::with_capacity(inventory.len());
        let mut records = Vec::new();
        let mut built_records = Vec::new();
        for (item, built) in inventory {
            if let (Some(plan), Some(built)) = (&item.plan, built) {
                self.save_switch_preparation(tx, plan, &built)?;
                records.push(BaselineRecord {
                    table: item.entry.table,
                    grant_id: item.entry.grant_id.clone(),
                    record_id: built.record_id.clone(),
                    record_digest: built.record_digest.clone(),
                    deliver_until_ms: built.deliver_until_ms,
                });
                built_records.push(built);
            }
            entries.push(item.entry);
        }
        let baseline = SwitchBaseline {
            role,
            fleet_id: fleet,
            verified_heads: heads.to_vec(),
            entries: entries.clone(),
            records,
        };
        tx.insert_secret_switch_run(
            &run_id,
            &baseline,
            card_request(
                &run_id,
                built_records.iter().map(|record| {
                    (
                        record.record_bytes.as_slice(),
                        record.payload_bytes.as_slice(),
                    )
                }),
            )
            .as_ref(),
        )?;
        Ok(Ok(SecretSwitchPreparation {
            run_id,
            role,
            entries,
            card,
        }))
    }

    pub(super) fn save_switch_preparation(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        plan: &SwitchPlan,
        built: &BuiltSecretPermission,
    ) -> rusqlite::Result<()> {
        let (name, provider, flow, covered) = match plan {
            SwitchPlan::Agent { name, covered, .. } => (name, None, None, covered.as_deref()),
            SwitchPlan::FlowSecret {
                name,
                flow,
                covered,
                ..
            } => (name, None, Some(flow), covered.as_deref()),
            SwitchPlan::FlowCredential {
                name,
                flow,
                provider,
                ..
            } => (name, Some(*provider), Some(flow), None),
        };
        if let Some(flow) = flow {
            tx.deactivate_flow_binding_preparation(&flow.install_id, name)?;
        }
        // No request id: a switch record answers no agent card, so its container applies on
        // delivery without waiting for a feed answer.
        tx.save_secret_preparation_with_review(
            built,
            &plan.pin(),
            name,
            provider,
            flow,
            None,
            crate::store::fleet_records::secrets::PreparationReview::Copied(covered),
        )
    }

    /// For the switch commit, inside its one transaction and before it writes anything:
    /// compare a fresh inventory, mapped with the heads recorded at preparation, against the
    /// run's baseline. It refuses `inventory_changed` when the role or current fleet changed,
    /// the run is no longer open, a grant was added, removed or changed in any recorded
    /// field or mapping, or a prepared record is no longer held active by this vault with its
    /// `deliver_until_ms` still ahead. Reads only. On a refusal the caller rolls the commit
    /// back and then discards the run with `reset_open_secret_switch_runs`.
    pub fn check_secret_switch_baseline(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        run_id: &str,
        now: u64,
    ) -> rusqlite::Result<Result<(), SecretSwitchRefusal>> {
        let role_changed = || {
            Err(SecretSwitchRefusal::InventoryChanged {
                ids: Vec::new(),
                role_changed: true,
            })
        };
        let Some(baseline) = tx.open_secret_switch_run(run_id)? else {
            return Ok(role_changed());
        };
        let fleet = tx.current_fleet()?;
        if tx.secret_switch_role().ok() != Some(baseline.role) || fleet != baseline.fleet_id {
            return Ok(role_changed());
        }
        // The commit files the run's card, and nobody is asked on a removed computer.
        if !baseline.records.is_empty() && tx.computer_was_removed()? {
            return Ok(role_changed());
        }
        let now_signed = i64::try_from(now).map_err(|_| rusqlite::Error::InvalidQuery)?;
        let current: Vec<SwitchInventoryEntry> = self
            .switch_inventory(tx, &fleet, &baseline.verified_heads, now_signed)?
            .into_iter()
            .map(|(item, _)| item.entry)
            .collect();
        let mut ids = changed_grant_ids(&baseline.entries, &current);
        for record in &baseline.records {
            if !tx.secret_switch_record_held(record, now)? {
                ids.insert(record.grant_id.clone());
            }
        }
        Ok(if ids.is_empty() {
            Ok(())
        } else {
            Err(SecretSwitchRefusal::InventoryChanged {
                ids: ids.into_iter().collect(),
                role_changed: false,
            })
        })
    }

    /// Commit a prepared secrets switch run: the only write of this vault's mode, which never
    /// goes back. Call it from the operator route only, after Gate 2 (the admin surface's
    /// master-key challenge) and the operator's confirmation of the run
    /// `prepare_secret_switch` returned. A vault with nothing to lose makes the same commit
    /// by itself through `switch_secrets_automatically`.
    ///
    /// In one transaction it:
    /// - refuses `already_switched` when the mode is already `"fleet"`, writing nothing;
    /// - runs [`Self::check_secret_switch_baseline`]: a changed role or fleet, a run that is no
    ///   longer open, a changed inventory or a prepared record no longer held refuses
    ///   `inventory_changed`;
    /// - writes the mode `"fleet"`, which stops forwarding secret requests;
    /// - moves every `secret_grants` and `secret_flow_grants` row, and every `flow_entry_grants`
    ///   row except connection items, into the retired-row tables, so the next use of a
    ///   retired permission asks anew until a re-approval record applies;
    /// - consumes every request filed while forwarding (agent, sudo, delete, flow, saved-key
    ///   and connection statements), keeping each statement as a filed request in mode
    ///   `"forwarded"`, so a late answer mints nothing and reads back `mode_changed`, and a
    ///   pending delete needs a fresh review;
    /// - marks the run committed: from then on the card filing pass files its re-approval card
    ///   (if it has one) until filed, settled or past its earliest record deadline, and
    ///   catch-up waits for the next `fleet.records_caught_up` receipt, both resuming from
    ///   the store after a crash. Read their state with `secret_switch_card_status` and
    ///   `secret_catch_up_status`;
    /// - appends one audit row that names an operator as the one who started the switch.
    ///
    /// A refusal commits nothing. After an `inventory_changed` refusal this call also
    /// discards the run's prepared records and clears its baseline, in a transaction of its
    /// own, so the caller does nothing more: a rerun starts again from preflight and a fresh
    /// preparation. `now` is the commit time in milliseconds.
    pub fn commit_secret_switch(
        &self,
        store: &EncryptedStore,
        run_id: &str,
        now: u64,
    ) -> Result<Result<SecretSwitchDataStep, SecretSwitchRefusal>, StoreOpError> {
        let outcome = store.with_fleet_record_transaction_at(
            || now,
            |tx, now| self.commit_secret_switch_in(tx, run_id, now, SecretSwitchStart::Operator),
        )?;
        if matches!(outcome, Err(SecretSwitchRefusal::InventoryChanged { .. })) {
            store.with_fleet_record_transaction_at(
                || now,
                |tx, now| tx.reset_open_secret_switch_runs(now),
            )?;
        }
        Ok(outcome)
    }

    /// The commit itself, inside the caller's transaction. The audit row is part of it and
    /// names who started the switch.
    pub(super) fn commit_secret_switch_in(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        run_id: &str,
        now: u64,
        started: SecretSwitchStart,
    ) -> rusqlite::Result<Result<SecretSwitchDataStep, SecretSwitchRefusal>> {
        if tx.permission_mode_is_fleet()? {
            return Ok(Err(SecretSwitchRefusal::AlreadySwitched));
        }
        if let Err(refusal) = self.check_secret_switch_baseline(tx, run_id, now)? {
            return Ok(Err(refusal));
        }
        let step = tx.secret_switch_data_step(run_id, now)?;
        tx.audit_secret_switch(run_id, started)?;
        Ok(Ok(step))
    }
}
