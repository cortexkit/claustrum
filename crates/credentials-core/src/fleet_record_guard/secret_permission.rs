//! Build a single permission for this vault without persisting or accepting it.

use cingulate_grant::{
    secret_use::{flat_api_key, StatementRule},
    Decision, GrantInput, GrantPayload, Holder, RowInput, SecretDestination, SecretKind, Subject,
    SubjectKind,
};
use cortexkit_fleet_records::{fingerprint, Computers, Grant, Record};
use serde_json::json;

use super::{secret_delivery::SECRET_ACTIONS, FleetRecordGuard};
use crate::agent_secret::{
    FlowIdentity, SecretError, SecretScope, FLOW_SECRET_PENDING_LIFETIME_LIMIT_MS,
};

/// Leave the full install-approval window open, unless the permission expires sooner.
pub const SECRET_GRANT_DELIVER_WINDOW_MS: i64 = FLOW_SECRET_PENDING_LIFETIME_LIMIT_MS;

#[derive(Clone, Copy)]
pub enum AgentPermissionDuration {
    Hour,
    Permanent { workers: bool },
}

/// The approved HTTPS target of a saved key, not the provider's full host set.
pub struct CredentialPermissionDestination<'a> {
    pub host: &'a str,
    pub path_prefix: &'a str,
    pub location: &'a str,
}

/// Inputs resolved by the caller from the verified holder and reviewed binding.
pub enum SecretPermissionInput<'a> {
    Agent {
        name: &'a str,
        agent_id: &'a str,
        duration: AgentPermissionDuration,
        destination: &'a SecretScope,
        /// Also cover pressing the website's sign-in button. Only a saved login takes this.
        sign_in: bool,
    },
    FlowSecret {
        name: &'a str,
        flow: &'a FlowIdentity,
        destination: &'a SecretScope,
        methods: Option<&'a [String]>,
    },
    FlowCredential {
        credential_id: &'a str,
        flow: &'a FlowIdentity,
        destination: CredentialPermissionDestination<'a>,
        methods: &'a [String],
    },
}

/// How long a signed record can still be delivered to this vault.
enum Delivery {
    /// For [`SECRET_GRANT_DELIVER_WINDOW_MS`], but not after the permission's own end.
    WhileItCounts,
    WholeWindow,
}

pub struct BuiltSecretPermission {
    pub record_id: String,
    pub record_digest: String,
    pub record_bytes: Vec<u8>,
    pub payload_digest: String,
    pub payload_bytes: Vec<u8>,
    pub expires_at_ms: Option<i64>,
    pub deliver_until_ms: i64,
    /// Persist this alongside the exact bytes. It equals the destination the payload's row
    /// signs; release and the delivery check read it without decoding the payload.
    pub destination: SecretDestination,
}

impl FleetRecordGuard {
    /// Mint canonical unsigned bytes for a producer to persist in its preparation transaction.
    /// The computer comes from the same guard that evaluates delivery, not the install input.
    pub fn build_secret_permission(
        &self,
        fleet_id: &str,
        issued_at_ms: i64,
        replaces: Vec<String>,
        input: SecretPermissionInput<'_>,
    ) -> Result<BuiltSecretPermission, SecretError> {
        self.build_permission(
            Decision::Use,
            fleet_id,
            issued_at_ms,
            None,
            replaces,
            input,
            Delivery::WhileItCounts,
        )
    }

    /// The same record for a card that stays open for a day. It can be delivered for the whole
    /// day, also when the permission ends sooner: Approvals closes a card when the first of its
    /// records can no longer be delivered. An answer after the permission's end gives nothing.
    pub fn build_secret_permission_for_a_day(
        &self,
        fleet_id: &str,
        issued_at_ms: i64,
        input: SecretPermissionInput<'_>,
    ) -> Result<BuiltSecretPermission, SecretError> {
        self.build_permission(
            Decision::Use,
            fleet_id,
            issued_at_ms,
            None,
            Vec::new(),
            input,
            Delivery::WholeWindow,
        )
    }

    /// The same record for a permission this vault already granted before its secrets switch
    /// or before it joined another fleet: the person is asked to keep it, not to allow
    /// something new. The guard accepts it only for a record of one of this vault's own
    /// switch runs or join cards. `ends_at_ms` is the end the permission already has.
    pub(super) fn build_kept_secret_permission(
        &self,
        fleet_id: &str,
        issued_at_ms: i64,
        ends_at_ms: Option<i64>,
        input: SecretPermissionInput<'_>,
    ) -> Result<BuiltSecretPermission, SecretError> {
        self.build_permission(
            Decision::KeepExisting,
            fleet_id,
            issued_at_ms,
            ends_at_ms,
            Vec::new(),
            input,
            Delivery::WhileItCounts,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_permission(
        &self,
        decision: Decision,
        fleet_id: &str,
        issued_at_ms: i64,
        ends_at_ms: Option<i64>,
        replaces: Vec<String>,
        input: SecretPermissionInput<'_>,
        delivery: Delivery,
    ) -> Result<BuiltSecretPermission, SecretError> {
        let record_id = super::fixed_ids::record_id().map_err(|_| SecretError::StoreError)?;
        let machine = self.machine_id();
        let (row, destination, expires_at_ms) = input.into_row(machine, issued_at_ms)?;
        let expires_at_ms = ends_at_ms.or(expires_at_ms);
        let window_end = issued_at_ms
            .checked_add(SECRET_GRANT_DELIVER_WINDOW_MS)
            .ok_or(SecretError::InvalidParams)?;
        let deliver_until_ms = match delivery {
            Delivery::WhileItCounts => {
                expires_at_ms.map_or(window_end, |expires| expires.min(window_end))
            }
            Delivery::WholeWindow => window_end,
        };
        let computers = vec![machine.to_owned()];
        let payload = GrantPayload::encode(
            GrantInput {
                grant_id: record_id.clone(),
                issuer: "claustrum".into(),
                decision,
                rows: vec![row],
                computers: computers.clone(),
                expires_at_ms,
                replaces,
            },
            issued_at_ms,
        )
        .map_err(|_| SecretError::InvalidParams)?;
        let payload_digest = payload.payload_digest();
        let record_bytes = Record::Grant(Grant {
            id: record_id.clone(),
            fleet_id: fleet_id.into(),
            issuer: "claustrum".into(),
            computers: Computers::Listed(computers),
            payload_digest: payload_digest.clone(),
            issued_at_ms: issued_at_ms
                .try_into()
                .map_err(|_| SecretError::InvalidParams)?,
            deliver_until_ms: deliver_until_ms
                .try_into()
                .map_err(|_| SecretError::InvalidParams)?,
        })
        .canonical_bytes()
        .map_err(|_| SecretError::InvalidParams)?;
        Ok(BuiltSecretPermission {
            record_id,
            record_digest: fingerprint(&record_bytes),
            record_bytes,
            payload_digest,
            payload_bytes: payload.canonical_bytes().to_vec(),
            expires_at_ms,
            deliver_until_ms,
            destination,
        })
    }
}

impl SecretPermissionInput<'_> {
    fn into_row(
        self,
        machine: &str,
        issued_at_ms: i64,
    ) -> Result<(RowInput, SecretDestination, Option<i64>), SecretError> {
        let mut action = &SECRET_ACTIONS.only_use;
        let (holder, kind, id, destination, methods, expires_at_ms) = match self {
            Self::Agent {
                name,
                agent_id,
                duration,
                destination,
                sign_in,
            } => {
                if sign_in {
                    if !destination.is_site_login() {
                        return Err(SecretError::InvalidParams);
                    }
                    action = &SECRET_ACTIONS.sign_in;
                }
                let (workers, expires_at_ms) = match duration {
                    AgentPermissionDuration::Hour => (
                        false,
                        Some(
                            issued_at_ms
                                .checked_add(3_600_000)
                                .ok_or(SecretError::InvalidParams)?,
                        ),
                    ),
                    AgentPermissionDuration::Permanent { workers } => (workers, None),
                };
                (
                    Holder::Agent {
                        agent_id: agent_id.into(),
                        workers: Some(workers),
                    },
                    SubjectKind::Secret,
                    name.into(),
                    secret_destination(destination)?,
                    None,
                    expires_at_ms,
                )
            }
            Self::FlowSecret {
                name,
                flow,
                destination,
                methods,
            } => (
                flow_holder(machine, flow)?,
                SubjectKind::Secret,
                name.into(),
                secret_destination(destination)?,
                methods.map(<[String]>::to_vec),
                None,
            ),
            Self::FlowCredential {
                credential_id,
                flow,
                destination,
                methods,
            } => {
                let CredentialPermissionDestination {
                    host,
                    path_prefix,
                    location,
                } = destination;
                let rule = StatementRule {
                    host: host.into(),
                    path_prefix: path_prefix.into(),
                    port: None,
                };
                flat_api_key(&rule, location).map_err(|_| SecretError::InvalidParams)?;
                (
                    flow_holder(machine, flow)?,
                    SubjectKind::Credential,
                    format!("credential:{credential_id}"),
                    SecretDestination {
                        kind: SecretKind::AgentApiKey,
                        r#use: json!({"host":host, "path_prefix":path_prefix, "location":location}),
                        machine_id: None,
                    },
                    Some(methods.to_vec()),
                    None,
                )
            }
        };
        let row = RowInput {
            holder,
            subject: Subject {
                kind,
                id,
                // Every subject built here is a secret or an automation's saved key, and
                // both sign the destination the vault reviewed.
                destination: Some(destination.clone()),
            },
            resource: None,
            actions: vec![action.clone()],
            groups: Vec::new(),
            methods,
        };
        Ok((row, destination, expires_at_ms))
    }
}

/// Whether a permission record can sign a destination with a port or an IP address. Older
/// versions of `cingulate-grant` refuse both, so ask the crate itself instead of its version.
pub(crate) fn records_sign_ports() -> bool {
    static SIGNED: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
        [
            json!({"host":"host.example","port":8443}),
            json!({"host":"192.0.2.10"}),
            json!({"rules":[{"host":"192.0.2.10"},{"host":"host.example","port":8443}]}),
        ]
        .iter()
        .all(record_signs)
    });
    *SIGNED
}

/// Whether the crate encodes a permission for an API key with these rules.
fn record_signs(rules: &serde_json::Value) -> bool {
    let location = Some("authorization_bearer");
    let Ok(scope) = SecretScope::from_input("agent_api_key", rules, location) else {
        return false;
    };
    let machine = "0".repeat(32);
    let input = SecretPermissionInput::Agent {
        name: "example",
        agent_id: "agent-example",
        duration: AgentPermissionDuration::Permanent { workers: false },
        destination: &scope,
        sign_in: false,
    };
    input.into_row(&machine, 1).is_ok_and(|(row, _, _)| {
        let grant = GrantInput {
            grant_id: "0".repeat(32),
            issuer: "claustrum".into(),
            decision: Decision::Use,
            rows: vec![row],
            computers: vec![machine.clone()],
            expires_at_ms: None,
            replaces: Vec::new(),
        };
        GrantPayload::encode(grant, 1).is_ok()
    })
}

pub(crate) fn secret_destination(scope: &SecretScope) -> Result<SecretDestination, SecretError> {
    let kind = match scope {
        SecretScope::ApiKey { .. } | SecretScope::ApiKeyRules { .. } => SecretKind::AgentApiKey,
        SecretScope::SiteLogin { .. } | SecretScope::SiteLoginOrigins { .. } => {
            SecretKind::SiteLogin
        }
        SecretScope::LocalProgram { .. } => return Err(SecretError::InvalidParams),
    };
    Ok(SecretDestination {
        kind,
        r#use: scope.use_fields(),
        machine_id: None,
    })
}

fn flow_holder(machine: &str, flow: &FlowIdentity) -> Result<Holder, SecretError> {
    Ok(Holder::Flow {
        machine_id: machine.into(),
        flow_id: flow.flow_id.clone(),
        install_id: flow.install_id.clone(),
        version: flow
            .version
            .try_into()
            .map_err(|_| SecretError::InvalidParams)?,
        code_hash: flow.code_hash.clone(),
    })
}

pub(super) fn valid_holders(payload: &GrantPayload, machine: &str) -> bool {
    payload.rows().iter().all(|row| {
        row.resource().is_none()
            && match (row.subject().kind, row.holder()) {
                (
                    SubjectKind::Secret,
                    Holder::Agent {
                        workers: Some(_), ..
                    },
                ) => true,
                (
                    SubjectKind::Secret | SubjectKind::Credential,
                    Holder::Flow { machine_id, .. },
                ) => machine_id == machine,
                _ => false,
            }
    })
}

#[cfg(test)]
mod port_tests {
    use super::*;

    #[test]
    fn the_port_check_fails_only_for_the_port_or_address() {
        // Without a port or an address the same record is signed, so a refusal in the check
        // is about them and not about the rest of its example.
        assert!(record_signs(&json!({"host":"host.example"})));
        assert!(record_signs(
            &json!({"rules":[{"host":"a.example"},{"host":"b.example"}]})
        ));
    }
}
