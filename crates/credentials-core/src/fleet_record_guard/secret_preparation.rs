//! Persist the exact reviewed permission and recheck its local binding without granting use.

use cingulate_grant::{Action, Holder, SecretDestination};
use claustrum_providers::catalog::{ProviderCatalog, PROVIDER_CATALOG};
use cortexkit_fleet_records::{Computers, EffectiveSet};
use serde_json::Value;

use super::{
    effect,
    flow_bindings::{
        applied_flow_binding, other_binding_holds_selector, retire_stale_flow_preparations,
    },
    secret_delivery::SECRET_ACTIONS,
    FleetRecordGuard, VerifiedAgentStamp,
};
use crate::agent_secret::{self, FlowIdentity, SecretError, SecretFlowApproval, UseTarget};
use crate::store::fleet_records::{
    secrets::{SecretPin, SubjectStatus},
    AcceptedGrant, FleetRecordTransaction, GrantRow, RecordKey,
};
use crate::store::flow_entries::{
    valid_token_scope_method, EntryFlowError, FlowProvider, TOKEN_SCOPE_MAX_ENTRY_BYTES,
};
use crate::store::EncryptedStore;
use crate::CredentialKind;

use super::{
    AgentPermissionDuration, BuiltSecretPermission, CredentialPermissionDestination,
    SecretPermissionInput,
};

/// A producer has already authenticated the holder and, for a saved key, resolved the exact
/// entry. Preparation re-reads the subject and derives the signed use in the write transaction.
pub enum SecretPreparation<'a> {
    Agent {
        name: &'a str,
        stamp: VerifiedAgentStamp<'a>,
        duration: AgentPermissionDuration,
        request_id: &'a str,
        generation: u64,
    },
    FlowSecret(&'a SecretFlowApproval),
    FlowCredential {
        call: &'a SecretFlowApproval,
        credential_id: &'a str,
        provider: &'a str,
    },
}

/// The use data copied when the signed row was accepted. This does not substitute for checking
/// the caller, this call's target or the final release transaction.
pub struct FleetSecretUse {
    pub row: GrantRow,
    pub destination: SecretDestination,
    pub methods: Option<Vec<String>>,
    pub binding_name: String,
    pub resolved_provider: Option<String>,
    pub(crate) key: RecordKey,
    pub(crate) pin: SecretPin,
    pub(crate) first_released: bool,
    pub(crate) expires_at_ms: Option<u64>,
    pub(crate) covered: Option<String>,
}

/// A flow preparation and the request id its reply names. A repeat request for the same
/// binding returns the same record and request id while the preparation stays active.
pub struct PreparedFlowGrant {
    pub request_id: String,
    pub record: BuiltSecretPermission,
}

impl FleetRecordGuard {
    pub(super) fn secret_catalog(&self) -> ProviderCatalog<'static> {
        #[cfg(test)]
        if let Some(catalog) = self.secret_catalog_override {
            return catalog;
        }
        PROVIDER_CATALOG
    }

    /// Transactional preparation for producers that have resolved the call's subject. The switch
    /// can prepare records before changing mode; the guard still cannot apply them in that mode.
    pub fn prepare_secret_permission(
        &self,
        store: &EncryptedStore,
        now: i64,
        input: SecretPreparation<'_>,
    ) -> Result<BuiltSecretPermission, EntryFlowError> {
        let now_unsigned = u64::try_from(now).map_err(|_| SecretError::InvalidParams)?;
        store
            .with_fleet_record_transaction_at(
                || now_unsigned,
                |tx, _| self.prepare_in(tx, now, now_unsigned, input),
            )
            .map_err(|_| SecretError::StoreError)?
    }

    /// Preparation for a local fleet-mode caller, not for the switch's preflight.
    /// Persists unsigned bytes so delivery can later check exactly what was approved.
    pub fn prepare_local_fleet_permission(
        &self,
        store: &EncryptedStore,
        now: i64,
        input: SecretPreparation<'_>,
    ) -> Result<BuiltSecretPermission, EntryFlowError> {
        let now_unsigned = u64::try_from(now).map_err(|_| SecretError::InvalidParams)?;
        store
            .with_fleet_record_transaction_at(
                || now_unsigned,
                |tx, _| {
                    if !tx.permission_mode_is_fleet()? {
                        return Ok(Err(SecretError::InvalidParams.into()));
                    }
                    self.prepare_in(tx, now, now_unsigned, input)
                },
            )
            .map_err(|_| SecretError::StoreError)?
    }

    /// Preparation for Automations' `secret.request_flow_approval` on a `"fleet"` vault. Like
    /// [`Self::prepare_local_fleet_permission`], it files nothing and grants nothing; the
    /// reply carries the unsigned record for Automations' own install card.
    pub fn prepare_flow_install_grant(
        &self,
        store: &EncryptedStore,
        now: i64,
        input: SecretPreparation<'_>,
    ) -> Result<PreparedFlowGrant, EntryFlowError> {
        if matches!(input, SecretPreparation::Agent { .. }) {
            return Err(SecretError::InvalidParams.into());
        }
        let now_unsigned = u64::try_from(now).map_err(|_| SecretError::InvalidParams)?;
        store
            .with_fleet_record_transaction_at(
                || now_unsigned,
                |tx, _| {
                    if !tx.permission_mode_is_fleet()? {
                        return Ok(Err(SecretError::InvalidParams.into()));
                    }
                    let record = match self.prepare_in(tx, now, now_unsigned, input)? {
                        Ok(record) => record,
                        Err(error) => return Ok(Err(error)),
                    };
                    let Some(request_id) = tx
                        .flow_preparation_request_id(&record.record_id, || {
                            super::fixed_ids::request_id(now)
                        })?
                    else {
                        return Err(rusqlite::Error::InvalidQuery);
                    };
                    Ok(Ok(PreparedFlowGrant { request_id, record }))
                },
            )
            .map_err(|_| SecretError::StoreError)?
    }

    fn prepare_in(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        now: i64,
        now_unsigned: u64,
        input: SecretPreparation<'_>,
    ) -> rusqlite::Result<Result<BuiltSecretPermission, EntryFlowError>> {
        let invalid = || Err(SecretError::InvalidParams.into());
        let not_found = || Err(SecretError::NotFound.into());
        let fleet = tx.current_fleet()?;
        if fleet.is_empty() || tx.computer_was_removed()? {
            return Ok(invalid());
        }
        let (call, credential) = match input {
            SecretPreparation::Agent {
                name,
                stamp,
                duration,
                request_id,
                generation,
            } => {
                let Some(agent_id) = stamp.preparation_agent_id() else {
                    return Ok(invalid());
                };
                if request_id.is_empty() || agent_secret::validate_name(name).is_err() {
                    return Ok(invalid());
                }
                let Some((incarnation, scope)) = tx.current_secret_scope(name)? else {
                    return Ok(not_found());
                };
                let record = match self.build_secret_permission(
                    &fleet,
                    now,
                    vec![],
                    SecretPermissionInput::Agent {
                        name,
                        agent_id,
                        duration,
                        destination: &scope,
                        sign_in: false,
                    },
                ) {
                    Ok(record) => record,
                    Err(error) => return Ok(Err(error.into())),
                };
                if !tx.deactivate_older_agent_preparations(
                    agent_id,
                    name,
                    &incarnation,
                    request_id,
                    generation,
                )? {
                    return Ok(invalid());
                }
                tx.save_secret_preparation(
                    &record,
                    &SecretPin::Secret(incarnation),
                    name,
                    None,
                    None,
                    Some((request_id, generation)),
                )?;
                return Ok(Ok(record));
            }
            SecretPreparation::FlowSecret(call) => (call, None),
            SecretPreparation::FlowCredential {
                call,
                credential_id,
                provider,
            } => (call, Some((credential_id, provider))),
        };
        if agent_secret::validate_name(&call.name).is_err()
            || call.flow.validate().is_err()
            || call.target.validate().is_err()
        {
            return Ok(invalid());
        }
        let Ok(methods) =
            agent_secret::validate_flow_methods(&call.target, call.methods.as_deref())
        else {
            return Ok(invalid());
        };
        let named_destination = if credential.is_none()
            && matches!(call.target, UseTarget::ApiKey { .. })
        {
            use crate::store::secret_coverage;
            if secret_coverage::validate_flow_destination(&call.target).is_err() {
                return Ok(invalid());
            }
            let Some((incarnation, scope)) = tx.current_secret_scope(&call.name)? else {
                return Ok(not_found());
            };
            let Some(destination) = secret_coverage::flow_destination(&scope, &call.target) else {
                return Ok(not_found());
            };
            Some((incarnation, destination))
        } else {
            None
        };
        let provider_key = credential.map(|(_, provider)| provider);
        let machine = Some(self.machine_id());
        retire_stale_flow_preparations(tx, machine, Some(&call.flow.install_id), now_unsigned)?;
        if tx.connection_holds_fence(&call.flow, &call.name, provider_key, Some(now))? {
            return Ok(Err(EntryFlowError::GrantConflict));
        }
        // Another binding of this flow that already holds the provider keeps it.
        if let Some(provider) = provider_key {
            if other_binding_holds_selector(
                tx,
                machine,
                &call.flow,
                &call.name,
                provider,
                now_unsigned,
            )? {
                return Ok(Err(EntryFlowError::GrantConflict));
            }
        }
        let applied =
            applied_flow_binding(tx, machine, &call.flow.install_id, &call.name, now_unsigned)?;
        let previous = tx.previous_flow_preparation(&call.flow.install_id, &call.name)?;
        if applied
            .as_ref()
            .is_some_and(|(version, _)| *version > call.flow.version)
            || previous.as_ref().is_some_and(|(version, record)| {
                *version > call.flow.version && record.deliver_until_ms >= now
            })
        {
            return Ok(invalid());
        }
        let replaces = applied.into_iter().map(|(_, id)| id).collect();
        let (built, pin) = if let Some((credential_id, provider)) = credential {
            let UseTarget::ApiKey {
                scheme,
                port,
                host,
                path,
                ..
            } = &call.target
            else {
                return Ok(invalid());
            };
            let Some(provider) = FlowProvider::by_key(self.secret_catalog(), provider) else {
                return Ok(Err(EntryFlowError::UnknownProvider));
            };
            let Some(location) = provider.location() else {
                return Ok(Err(EntryFlowError::ProviderNotFlowUsable));
            };
            if scheme != "https" || *port != 443 || !provider.hosts.contains(&host.as_str()) {
                return Ok(Err(EntryFlowError::HostNotAllowed));
            }
            let Some(methods) = methods.as_deref() else {
                return Ok(invalid());
            };
            if path != "/" && path.ends_with('/')
                || provider.kind == CredentialKind::TokenKey
                    && methods.iter().any(|m| {
                        !valid_token_scope_method(m)
                            || m.len() + 1 + path.len() > TOKEN_SCOPE_MAX_ENTRY_BYTES
                    })
            {
                return Ok(invalid());
            }
            let Some(pin) =
                tx.current_credential_pin(credential_id, provider, self.secret_catalog(), true)?
            else {
                return Ok(not_found());
            };
            (
                self.build_secret_permission(
                    &fleet,
                    now,
                    replaces,
                    SecretPermissionInput::FlowCredential {
                        credential_id,
                        flow: &call.flow,
                        methods,
                        destination: CredentialPermissionDestination {
                            host,
                            path_prefix: path,
                            location: &location,
                        },
                    },
                ),
                SecretPin::Credential(pin),
            )
        } else {
            let (incarnation, scope) = match named_destination {
                Some(named) => named,
                None => {
                    let Some((incarnation, scope)) = tx.current_secret_scope(&call.name)? else {
                        return Ok(not_found());
                    };
                    if !agent_secret::SecretSender::Basal.admits(&scope)
                        || !call.target.matches(&scope)
                    {
                        return Ok(not_found());
                    }
                    (incarnation, scope)
                }
            };
            if tx.port_rule_unsupported(&scope)? {
                return Ok(Err(SecretError::SecretPortUnsupported.into()));
            }
            (
                self.build_secret_permission(
                    &fleet,
                    now,
                    replaces,
                    SecretPermissionInput::FlowSecret {
                        name: &call.name,
                        flow: &call.flow,
                        destination: &scope,
                        methods: methods.as_deref(),
                    },
                ),
                SecretPin::Secret(incarnation),
            )
        };
        let record = match built {
            Ok(record) => record,
            Err(error) => return Ok(Err(error.into())),
        };
        if let Some((_, previous)) = previous {
            if previous.deliver_until_ms >= now && same_review(&previous, &record)? {
                let key = RecordKey {
                    id: previous.record_id.clone(),
                    digest: previous.record_digest.clone(),
                };
                if let Some(prepared) = tx.prepared_secret(
                    &key,
                    &previous.record_bytes,
                    &previous.payload_digest,
                    &previous.payload_bytes,
                    now_unsigned,
                    false,
                )? {
                    if prepared.subject == pin
                        && prepared.resolved_provider.as_deref() == provider_key
                    {
                        let covers = match &prepared.subject {
                            SecretPin::Secret(incarnation) => {
                                match tx.current_secret_scope(&prepared.binding_name)? {
                                    Some((current, scope)) if current == *incarnation => tx
                                        .secret_coverage(
                                            incarnation,
                                            &scope,
                                            &prepared.destination,
                                            prepared.covered.as_deref(),
                                            Some(&call.target),
                                        )?
                                        .allows_use(),
                                    _ => false,
                                }
                            }
                            SecretPin::Credential(_) => true,
                        };
                        if covers {
                            return Ok(Ok(previous));
                        }
                    }
                }
            }
            tx.deactivate_preparation(&previous.record_id)?;
        }
        tx.save_secret_preparation(
            &record,
            &pin,
            &call.name,
            provider_key,
            Some(&call.flow),
            None,
        )?;
        Ok(Ok(record))
    }

    /// Resolve the binding of an accepted row without authenticating a caller. For agent
    /// use, use [`Self::fleet_agent_secret_use_state`] to also check the caller and target.
    pub fn fleet_secret_use_state(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        key: &RecordKey,
        row_key: &str,
        now: u64,
    ) -> rusqlite::Result<Option<FleetSecretUse>> {
        if !tx.permission_mode_is_fleet()? {
            return Ok(None);
        }
        let Some(state) = self
            .fleet_secret_use_candidates(tx, now, |grant, row| {
                &grant.key == key && row.row_key == row_key
            })?
            .pop()
        else {
            return Ok(None);
        };
        match tx.subject_status(&state.binding(), self.secret_catalog(), true)? {
            SubjectStatus::DestinationChanged => state.hold(tx)?,
            SubjectStatus::Current => return Ok(Some(state)),
            SubjectStatus::Missing
            | SubjectStatus::Changed
            | SubjectStatus::CoverageUnavailable => (),
        }
        Ok(None)
    }
}

fn same_review(
    previous: &BuiltSecretPermission,
    next: &BuiltSecretPermission,
) -> rusqlite::Result<bool> {
    let json = |bytes: &[u8]| {
        serde_json::from_slice::<Value>(bytes)
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
    };
    let record = json(&previous.record_bytes)?;
    let next_record = json(&next.record_bytes)?;
    let payload = json(&previous.payload_bytes)?;
    let next_payload = json(&next.payload_bytes)?;
    Ok(record["computers"] == next_record["computers"]
        && record["fleet_id"] == next_record["fleet_id"]
        && payload["rows"] == next_payload["rows"]
        && payload["replaces"] == next_payload["replaces"]
        && previous.destination.r#use == next.destination.r#use)
}

pub(super) fn flow_of(holder: &Holder) -> Option<FlowIdentity> {
    let Holder::Flow {
        flow_id,
        install_id,
        version,
        code_hash,
        ..
    } = holder
    else {
        return None;
    };
    Some(FlowIdentity {
        flow_id: flow_id.clone(),
        install_id: install_id.clone(),
        version: (*version).try_into().ok()?,
        code_hash: code_hash.clone(),
    })
}

pub(super) fn matches_machine(grant: &AcceptedGrant, machine: &str) -> bool {
    !grant.display_mismatch
        && matches!(&grant.computers, Computers::Listed(ids) if matches!(ids.as_slice(), [box_id] if box_id == machine))
}

pub(super) fn serves_on(
    tx: &FleetRecordTransaction<'_, '_>,
    grant: &AcceptedGrant,
    machine: &str,
    now: u64,
) -> rusqlite::Result<bool> {
    Ok(matches_machine(grant, machine) && !grant.out_of_time(tx, now)?)
}

/// Whether an accepted row lets its holder use its secret. Both published actions do.
pub(super) fn is_checked_use(row: &GrantRow) -> bool {
    super::secret_delivery::is_secret_row(row)
        && (has_checked(row, &SECRET_ACTIONS.only_use) || signs_in(row))
}

/// Whether an accepted row also lets its holder press the website's sign-in button without
/// asking the person again.
pub(crate) fn signs_in(row: &GrantRow) -> bool {
    row.subject["kind"] == "secret"
        && row.subject["destination"]["kind"] == "site_login"
        && row.holder["kind"] == "agent"
        && has_checked(row, &SECRET_ACTIONS.sign_in)
}

fn has_checked(row: &GrantRow, published: &Action) -> bool {
    row.actions.iter().any(|a| {
        a.checked
            && a.id == published.id
            && a.definition_digest == published.definition_digest
            && a.label == published.label
            && a.effect == published.effect.as_str()
    })
}

/// Whether the row's action is still among `actions`, which are left after replacements and
/// removals. A row of a secret has one action, and either kind counts the same here.
pub(super) fn action_survives(actions: &EffectiveSet, grant: &str, row: &GrantRow) -> bool {
    row.actions
        .iter()
        .any(|action| effect::includes_action(actions, grant, &row.row_key, &action.id))
}
