//! Fleet-mode Secrets page state for tests and recorded samples in the vault and its daemon:
//! the switch and its catch-up, stored secrets, accepted secret grants, local `once` and
//! `session` grants, and inert copies of other computers' grants. Each helper writes
//! straight to the tables the page reads, skipping signature checks, so it is for tests
//! only.

use cingulate_grant::{GrantInput, GrantPayload, Holder, RowInput, Subject, SubjectKind};
use cortexkit_fleet_records::{fingerprint, Computers, Grant, Record};
use rusqlite::params;

use crate::agent_secret::{FlowIdentity, SecretScope};
use crate::store::fleet_records::{RecordKey, StoredAction};
use crate::EncryptedStore;

/// Put the vault in fleet permission mode on `fleet` after a committed switch. With
/// `caught_up` a qualifying `fleet.records_caught_up` receipt has arrived since.
pub fn switched(store: &EncryptedStore, fleet: &str, caught_up: bool) {
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "INSERT INTO settings (name, value, updated_at_ms) VALUES ('fleet.current', ?1, 0)
                 ON CONFLICT(name) DO UPDATE SET value = excluded.value",
                [fleet],
            )?;
            tx.test_execute(
                "INSERT INTO secret_switch_runs (run_id, role, inventory_baseline, committed_at_ms,
                     catch_up_after_receipt_id, caught_up_receipt_id)
                 VALUES ('switch', 'single', x'00', 1, 0, ?1)",
                [caught_up.then_some(1)],
            )?;
            tx.test_execute(
                "UPDATE secret_permission_state SET mode = 'fleet' WHERE singleton = 1",
                [],
            )
        })
        .unwrap();
}

/// Store an active agent secret. Its envelope is a placeholder: the Secrets page lists
/// names and scopes and never opens a stored value.
pub fn agent_secret(store: &EncryptedStore, name: &str, incarnation: &str, scope: &SecretScope) {
    let (host, prefix, location, origin) = match scope {
        SecretScope::ApiKey {
            host,
            path_prefix,
            location,
        } => (
            Some(host.as_str()),
            path_prefix.as_deref(),
            Some(location.as_str()),
            None,
        ),
        SecretScope::SiteLogin { origin } => (None, None, None, Some(origin.as_str())),
        SecretScope::ApiKeyRules { location, .. } => (None, None, Some(location.as_str()), None),
        SecretScope::SiteLoginOrigins { .. } | SecretScope::LocalProgram { .. } => {
            (None, None, None, None)
        }
    };
    let scope_json = scope.scope_json().unwrap();
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "INSERT INTO agent_secrets (name, kind, incarnation, state, host, path_prefix,
                     location, origin, record_version, key_id, envelope, created_at_ms, scope_json)
                 VALUES (?1, ?2, ?3, 'active', ?4, ?5, ?6, ?7, 1, 'test', x'00', 1, ?8)",
                params![
                    name,
                    scope.kind(),
                    incarnation,
                    host,
                    prefix,
                    location,
                    origin,
                    scope_json
                ],
            )
        })
        .unwrap();
}

fn row(holder: Holder, name: &str, scope: &SecretScope, methods: Option<Vec<String>>) -> RowInput {
    RowInput {
        holder,
        subject: Subject {
            kind: SubjectKind::Secret,
            id: name.into(),
            destination: Some(
                crate::fleet_record_guard::secret_permission::secret_destination(scope).unwrap(),
            ),
        },
        resource: None,
        actions: vec![crate::agent_policy::secret_vocabulary::load().unwrap()],
        groups: Vec::new(),
        methods,
    }
}

fn input(grant_id: &str, computer: &str, row: RowInput, expires_at_ms: Option<i64>) -> GrantInput {
    GrantInput {
        grant_id: grant_id.into(),
        issuer: "claustrum".into(),
        decision: cingulate_grant::Decision::Use,
        rows: vec![row],
        computers: vec![computer.into()],
        expires_at_ms,
        replaces: Vec::new(),
    }
}

/// A secret grant for an agent on `computer`. `workers` covers the agent's workers too.
pub fn agent_grant_input(
    grant_id: &str,
    computer: &str,
    name: &str,
    scope: &SecretScope,
    agent_id: &str,
    workers: bool,
    expires_at_ms: Option<i64>,
) -> GrantInput {
    let holder = Holder::Agent {
        agent_id: agent_id.into(),
        workers: Some(workers),
    };
    input(
        grant_id,
        computer,
        row(holder, name, scope, None),
        expires_at_ms,
    )
}

/// A secret grant for one installed flow version on `computer`.
pub fn flow_grant_input(
    grant_id: &str,
    computer: &str,
    name: &str,
    scope: &SecretScope,
    flow: &FlowIdentity,
    methods: Option<Vec<String>>,
) -> GrantInput {
    let holder = Holder::Flow {
        machine_id: computer.into(),
        flow_id: flow.flow_id.clone(),
        install_id: flow.install_id.clone(),
        version: flow.version.try_into().unwrap(),
        code_hash: flow.code_hash.clone(),
    };
    input(grant_id, computer, row(holder, name, scope, methods), None)
}

fn signed_bytes(
    input: &GrantInput,
    fleet: &str,
    issued: u64,
) -> (RecordKey, Vec<u8>, GrantPayload) {
    let payload = GrantPayload::encode(input.clone(), issued as i64).unwrap();
    let record = Record::Grant(Grant {
        id: input.grant_id.clone(),
        fleet_id: fleet.into(),
        issuer: input.issuer.clone(),
        computers: Computers::Listed(input.computers.clone()),
        payload_digest: payload.payload_digest(),
        issued_at_ms: issued,
        deliver_until_ms: issued + 1,
    })
    .canonical_bytes()
    .unwrap();
    let key = RecordKey {
        id: input.grant_id.clone(),
        digest: fingerprint(&record),
    };
    (key, record, payload)
}

/// Accept `input` on this computer as if its signed record had passed the guard: the
/// accepted grant, its rows and each row's reviewed use of the stored secret at
/// `incarnation`. Returns the record id and digest.
pub fn accept_secret_grant(
    store: &EncryptedStore,
    fleet: &str,
    input: GrantInput,
    issued: u64,
    incarnation: &str,
) -> RecordKey {
    let (key, _, payload) = signed_bytes(&input, fleet, issued);
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "INSERT INTO fleet_accepted_grants (grant_id, record_digest, issuer, fleet_id,
                     computers, issued_at_ms, deliver_until_ms, expires_at_ms, replaces, accepted_at_ms)
                 VALUES (?1, ?2, 'claustrum', ?3, ?4, ?5, ?6, ?7, '[]', ?5)",
                params![
                    key.id,
                    key.digest,
                    fleet,
                    json(&Computers::Listed(input.computers.clone())),
                    issued as i64,
                    issued as i64 + 1,
                    input.expires_at_ms
                ],
            )?;
            for row in payload.rows() {
                let actions: Vec<StoredAction> = row
                    .actions()
                    .iter()
                    .map(|action| StoredAction {
                        id: action.id.clone(),
                        definition_digest: action.definition_digest.clone(),
                        label: action.label.clone(),
                        effect: action.effect.as_str().into(),
                        checked: true,
                    })
                    .collect();
                tx.test_execute(
                    "INSERT INTO fleet_grant_rows (grant_id, row_key, holder, subject, resource, actions)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        key.id,
                        row.row_key(),
                        json(row.holder()),
                        json(row.subject()),
                        json(&row.resource()),
                        json(&actions)
                    ],
                )?;
                tx.test_execute(
                    "INSERT INTO fleet_secret_grant_use (grant_id, row_key, destination, methods,
                         incarnation, binding_name)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        key.id,
                        row.row_key(),
                        json(&row.subject().destination),
                        row.methods().map(|methods| json(&methods)),
                        incarnation,
                        row.subject().id
                    ],
                )?;
            }
            Ok(())
        })
        .unwrap();
    key
}

/// Record that this computer's grant `id` was last used at `at_ms`.
pub fn mark_used(store: &EncryptedStore, id: &str, at_ms: i64) {
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "UPDATE fleet_secret_grant_use SET first_released = 1, last_use_ms = ?2
                 WHERE grant_id = ?1",
                params![id, at_ms],
            )
        })
        .unwrap();
}

/// Keep a verified copy of `input`, a grant for another computer (its only listed
/// computer), issued at `issued`. Returns the record id and digest.
pub fn keep_inert_copy(
    store: &EncryptedStore,
    fleet: &str,
    input: GrantInput,
    issued: u64,
) -> RecordKey {
    let (key, record, payload) = signed_bytes(&input, fleet, issued);
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "INSERT INTO fleet_secret_inert_copies
                     (fleet_id, target_computer_id, record_id, record_digest, record, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    fleet,
                    input.computers[0],
                    key.id,
                    key.digest,
                    record,
                    payload.canonical_bytes()
                ],
            )
        })
        .unwrap();
    key
}

/// A local `once` or `session` grant, the kind a phone's answer to a fleet-mode card
/// stores, for the agent (if any) asking from one scope, optionally with the reviewed
/// local-program use.
#[allow(clippy::too_many_arguments)]
pub fn local_secret_grant(
    store: &EncryptedStore,
    grant_id: &str,
    name: &str,
    incarnation: &str,
    duration: &str,
    agent_id: Option<&str>,
    local_use: Option<&str>,
    expires_at_ms: i64,
    last_use_ms: Option<i64>,
) {
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner,
                     scope_kind, scope_ref, coverage, duration, expires_at_ms, granted_at_ms,
                     envelope_sha256, agent_id, local_use, last_use_ms, session_epoch)
                 VALUES (?1, ?2, ?3, 'reserved:prefrontal', 'head', 'scope', 'scope', ?4, ?5, 1,
                     'test-envelope', ?6, ?7, ?8, 1)",
                params![
                    grant_id,
                    name,
                    incarnation,
                    duration,
                    expires_at_ms,
                    agent_id,
                    local_use,
                    last_use_ms
                ],
            )
        })
        .unwrap();
}

/// Serialize a stored column the way the store writes it.
fn json<T: serde::Serialize + ?Sized>(value: &T) -> String {
    serde_json::to_string(value).unwrap()
}
