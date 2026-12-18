//! Build a single permission for this vault without persisting or accepting it.

use cingulate_grant::{
    Decision, GrantInput, GrantPayload, Holder, RowInput, SecretDestination, SecretKind, Subject,
    SubjectKind,
};
use cortexkit_fleet_records::{fingerprint, Computers, Grant, Record};
use serde_json::json;

use super::{secret_delivery::PUBLISHED_ACTION, FleetRecordGuard};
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

pub struct BuiltSecretPermission {
    pub record_id: String,
    pub record_digest: String,
    pub record_bytes: Vec<u8>,
    pub payload_digest: String,
    pub payload_bytes: Vec<u8>,
    pub expires_at_ms: Option<i64>,
    pub deliver_until_ms: i64,
    /// Persist this alongside the exact bytes. The pinned payload has no destination on
    /// a credential subject, even though the vault must retain the reviewed target.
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
        let mut random = [0; 16];
        getrandom::getrandom(&mut random).map_err(|_| SecretError::StoreError)?;
        let record_id = format!("{:032x}", u128::from_be_bytes(random));
        let machine = self.machine_id();
        let (row, destination, expires_at_ms) = input.into_row(machine, issued_at_ms)?;
        let window_end = issued_at_ms
            .checked_add(SECRET_GRANT_DELIVER_WINDOW_MS)
            .ok_or(SecretError::InvalidParams)?;
        let deliver_until_ms = expires_at_ms.map_or(window_end, |expires| expires.min(window_end));
        let computers = vec![machine.to_owned()];
        let payload = GrantPayload::encode(
            GrantInput {
                grant_id: record_id.clone(),
                issuer: "claustrum".into(),
                decision: Decision::Use,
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
        let (holder, kind, id, destination, methods, expires_at_ms) = match self {
            Self::Agent {
                name,
                agent_id,
                duration,
                destination,
            } => {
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
                cingulate_grant::secret_use::flat_api_key(host, path_prefix, location)
                    .map_err(|_| SecretError::InvalidParams)?;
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
                destination: (kind == SubjectKind::Secret).then(|| destination.clone()),
            },
            resource: None,
            actions: vec![PUBLISHED_ACTION.clone()],
            groups: Vec::new(),
            methods,
        };
        Ok((row, destination, expires_at_ms))
    }
}

fn secret_destination(scope: &SecretScope) -> Result<SecretDestination, SecretError> {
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

pub(super) fn valid_addressed_rows(payload: &GrantPayload, machine: &str) -> bool {
    matches!(payload.computers(), [target] if target == machine)
        && payload.rows().iter().all(|row| {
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
