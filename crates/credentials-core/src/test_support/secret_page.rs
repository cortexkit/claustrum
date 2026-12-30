//! Fleet-mode Secrets page state for tests and recorded samples in the vault and its daemon:
//! the switch and its catch-up, stored secrets, enrolled SSH keys, accepted secret grants,
//! local `once` and `session` grants, and inert copies of other computers' grants. Each
//! helper writes straight to the tables the page reads, skipping signature checks, so it
//! is for tests only.

use base64::Engine;
use cingulate_grant::{GrantInput, GrantPayload, Holder, RowInput, Subject, SubjectKind};
use cortexkit_fleet_records::{fingerprint, Computers, Grant, Record};
use rusqlite::params;
use serde_json::{json, Value};

use crate::agent_secret::{FlowIdentity, LocalUse, SecretScope};
use crate::audit::{AuditCtx, AuditOp};
use crate::record::{AgentSsh, AgentSshTarget, CredentialKind, VaultRecord};
use crate::store::fleet_records::{RecordKey, StoredAction};
use crate::EncryptedStore;

/// Pin a producer's sample while replacing the incarnation and clock values allocated by the rig.
pub fn record_secret_edit_sample(file: &str, mut value: Value) {
    fn normalize(value: &mut Value) {
        match value {
            Value::Object(fields) => {
                for (field, child) in fields {
                    match field.as_str() {
                        "incarnation" if child.is_string() => {
                            *child = json!("0123456789abcdef0123456789abcdef");
                        }
                        "created_at_ms" if child.is_number() => *child = json!(1700000000000_i64),
                        _ => normalize(child),
                    }
                }
            }
            Value::Array(values) => values.iter_mut().for_each(normalize),
            _ => {}
        }
    }
    normalize(&mut value);
    let path = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module/tests/fixtures/secret-edit-v1"
    ))
    .join(file);
    let bytes = format!("{}\n", serde_json::to_string_pretty(&value).unwrap());
    if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
        std::fs::write(&path, &bytes).unwrap();
    }
    assert_eq!(std::fs::read_to_string(path).unwrap(), bytes, "{file}");
}

/// Preserve published samples from before secrets were editable and associated with programs.
/// Check the live edit metadata before projecting the older wire shape.
pub fn project_legacy_secret_list(result: &mut Value) {
    for array in ["secrets", "program_secrets"] {
        if let Some(rows) = result.get_mut(array) {
            for row in rows.as_array_mut().expect("listed secrets") {
                let expected = (row["kind"] == "agent_api_key").then(|| json!([]));
                let fields = row.as_object_mut().expect("secret row");
                let actual = fields.remove("programs");
                let revision = fields.remove("revision").and_then(|value| value.as_u64());
                if array == "secrets" {
                    let keeps = fields
                        .remove("edit_keeps")
                        .expect("edit_keeps on a saved secret");
                    assert!(keeps["permissions"].is_u64() && keeps["automations"].is_u64());
                    fields.remove("behind");
                    fields.remove("awaits");
                    remove_covers(row);
                }
                assert_eq!(actual, expected, "programs on legacy sample row {row}");
                assert!(
                    revision.is_some_and(|number| number > 0),
                    "listed secret revision must be positive: {row}"
                );
            }
        }
    }
    if let Some(computers) = result
        .get_mut("other_computers")
        .and_then(Value::as_array_mut)
    {
        for computer in computers {
            for row in computer["secrets"].as_array_mut().expect("remote secrets") {
                remove_covers(row);
            }
        }
    }
}

/// The rows of `permissions.list` as they were before they named the websites that a
/// permission still covers.
pub fn project_legacy_permissions(result: &mut Value) {
    remove_covers(result);
}

fn remove_covers(row: &mut Value) {
    for array in ["grants", "flow_grants", "fleet_grants"] {
        if let Some(grants) = row.get_mut(array).and_then(Value::as_array_mut) {
            for grant in grants {
                if let Some(covers) = grant
                    .as_object_mut()
                    .expect("listed grant")
                    .remove("covers")
                {
                    assert!(covers["rules"].is_array() || covers["origins"].is_array());
                }
            }
        }
    }
}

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
                     catch_up_after_receipt_id)
                 VALUES ('switch', 'single', x'00', 1, 0)",
                [],
            )?;
            tx.test_execute(
                "UPDATE secret_permission_state SET mode = 'fleet' WHERE singleton = 1",
                [],
            )
        })
        .unwrap();
    if caught_up {
        assert!(store.test_answer_fleet_catch_up(fleet, 0).unwrap());
    }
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
        SecretScope::ProgramsOnly
        | SecretScope::SiteLoginOrigins { .. }
        | SecretScope::LocalProgram { .. } => (None, None, None, None),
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
            )?;
            crate::store::secret_coverage::seed_rules(tx.test_connection(), incarnation, scope)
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
        actions: vec![
            crate::agent_policy::secret_vocabulary::load()
                .unwrap()
                .only_use,
        ],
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
                if let Some((_, scope)) = tx.current_secret_scope(&row.subject().id)?.filter(|(current, _)| current == incarnation) {
                    if let Some(reviewed) = row.subject().destination.as_ref().and_then(crate::fleet_record_guard::signed_scope) {
                        let covered = crate::store::secret_coverage::snapshot(tx.test_connection(), incarnation, &scope, Some(&reviewed))?;
                        tx.test_execute(
                            "INSERT INTO fleet_secret_covered (grant_id, row_key, incarnation, covered) VALUES (?1, ?2, ?3, ?4)",
                            params![key.id, row.row_key(), incarnation, covered],
                        )?;
                    }
                }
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
    keep_inert_copy_with_replay_digest(store, fleet, input, issued, None)
}

/// Seed an inert copy for a wire-reply replay whose original record bytes are not in the
/// sample. Use the recorded digest as the lookup key without changing the sample reply.
pub fn keep_inert_copy_with_replay_digest(
    store: &EncryptedStore,
    fleet: &str,
    input: GrantInput,
    issued: u64,
    replay_digest: Option<&str>,
) -> RecordKey {
    let (mut key, record, payload) = signed_bytes(&input, fleet, issued);
    if let Some(digest) = replay_digest {
        key.digest = digest.to_owned();
    }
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

/// The reviewed use behind a local grant, given as the members of the request the agent
/// sent. A grant on an API key or a login has none.
#[derive(Clone, Copy, Debug)]
pub enum LocalUseRequest<'a> {
    /// A local program request (`sudo` / `sudo_password`): `program`, `use`, `target`,
    /// `command`, `workdir`, `purpose`, `expects` and `undoable`.
    Program(&'a Value),
    /// An SSH signing request (`ssh` / `ssh_sign`): `program`, `use`, `target`, `command`
    /// and `workdir`, with the SSH fingerprint of the enrolled key that signs.
    Ssh {
        request: &'a Value,
        fingerprint: &'a str,
    },
}

/// The `local_use` text a real approval stores for a grant on `name`. The request goes
/// through the vault's own `LocalUse` parser and member projection, so a malformed or
/// outdated shape panics here instead of reaching a sample. An SSH grant also records
/// the key it signs with, as the vault's SSH approvals do.
pub fn stored_local_use(name: &str, request: LocalUseRequest<'_>) -> String {
    let (members, fingerprint) = match request {
        LocalUseRequest::Program(members) => (members, None),
        LocalUseRequest::Ssh {
            request,
            fingerprint,
        } => (request, Some(fingerprint)),
    };
    let local = LocalUse::from_value(members)
        .unwrap_or_else(|error| panic!("not a valid local-use request: {error:?}"));
    assert_eq!(
        local.is_ssh(),
        fingerprint.is_some(),
        "an SSH request needs the key fingerprint, and only an SSH request takes one"
    );
    let mut stored = local.members();
    if let Some(fingerprint) = fingerprint {
        stored["key"] = json!({"credential_id": name, "fingerprint": fingerprint});
    }
    stored.to_string()
}

/// A test-only Ed25519 signing key in PKCS#8 v1 PEM (RFC 8410), derived from `seed`.
pub fn ed25519_pem(seed: [u8; 32]) -> String {
    let mut der = vec![
        0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20,
    ];
    der.extend_from_slice(&seed);
    format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(der)
    )
}

/// The SSH fingerprint the vault gives the Ed25519 key in `pem`: `SHA256:` and the
/// unpadded standard base64 of the SHA-256 of the key's SSH public-key blob.
pub fn ssh_fingerprint(pem: &str) -> String {
    let public = crate::signing::public_key_ed25519(pem).unwrap();
    let mut blob = b"\0\0\0\x0bssh-ed25519\0\0\0\x20".to_vec();
    for pair in public.public_key_hex.as_bytes().as_chunks::<2>().0 {
        blob.push(u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap());
    }
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(crate::store::payload_hash(&blob))
    )
}

/// Store `pem` as the signing key `id`, enrolled for agent SSH signing to `targets`, with
/// local programs turned on as enrollment requires. Its incarnation is then set to
/// `incarnation`, because the vault picks a random one and recorded samples must not
/// change between runs. Returns the key's SSH fingerprint.
pub fn enrolled_ssh_key(
    store: &EncryptedStore,
    id: &str,
    incarnation: &str,
    pem: &str,
    targets: Vec<AgentSshTarget>,
) -> String {
    store
        .create_audited(
            id,
            &VaultRecord::new_static(
                CredentialKind::SigningKey,
                "test",
                pem.as_bytes().to_vec(),
                None,
            ),
            AuditCtx::admin(AuditOp::Put),
        )
        .unwrap();
    store
        .set_secret_local_programs_audited(true, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap();
    store
        .set_agent_ssh_audited(id, Some(AgentSsh { targets }), "operator")
        .unwrap();
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "UPDATE credentials SET incarnation = ?2 WHERE credential_id = ?1",
                [id, incarnation],
            )
        })
        .unwrap();
    ssh_fingerprint(pem)
}

/// A local `once` or `session` grant, the kind a phone's answer to a fleet-mode card
/// stores, for the agent (if any) asking from one scope. A grant for a local program or
/// an SSH key also stores the reviewed use, built by [`stored_local_use`].
#[allow(clippy::too_many_arguments)]
pub fn local_secret_grant(
    store: &EncryptedStore,
    grant_id: &str,
    name: &str,
    incarnation: &str,
    duration: &str,
    agent_id: Option<&str>,
    local_use: Option<LocalUseRequest<'_>>,
    expires_at_ms: i64,
    last_use_ms: Option<i64>,
) {
    let local_use = local_use.map(|request| stored_local_use(name, request));
    store
        .with_fleet_record_transaction(|tx| {
            let covered = match tx.current_secret_scope(name)? {
                Some((current, scope)) if current == incarnation && local_use.is_none() => {
                    crate::store::secret_coverage::snapshot(
                        tx.test_connection(),
                        incarnation,
                        &scope,
                        None,
                    )?
                }
                _ => None,
            };
            tx.test_execute(
                "INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner,
                     scope_kind, scope_ref, coverage, duration, expires_at_ms, granted_at_ms,
                     envelope_sha256, agent_id, local_use, last_use_ms, session_epoch, covered)
                 VALUES (?1, ?2, ?3, 'reserved:prefrontal', 'head', 'scope', 'scope', ?4, ?5, 1,
                     'test-envelope', ?6, ?7, ?8, 1, ?9)",
                params![
                    grant_id,
                    name,
                    incarnation,
                    duration,
                    expires_at_ms,
                    agent_id,
                    local_use,
                    last_use_ms,
                    covered,
                ],
            )
        })
        .unwrap();
}

/// Serialize a stored column the way the store writes it.
fn json<T: serde::Serialize + ?Sized>(value: &T) -> String {
    serde_json::to_string(value).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fingerprint helper agrees with the vault: the local-use sample pack records the
    /// fingerprint the vault itself computed for the key with seed 11.
    #[test]
    fn ssh_fingerprint_matches_the_vault_recorded_one() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/vectors/secret-local-use-vectors-v1.2/vectors.json");
        let pack: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let recorded = &pack["list"]["json"]["ssh_keys"][0]["fingerprint"];
        assert!(recorded.is_string(), "{recorded}");
        assert_eq!(ssh_fingerprint(&ed25519_pem([11; 32])), *recorded);
    }

    #[test]
    fn stored_local_use_keeps_the_request_members_and_adds_the_ssh_key() {
        let sudo = json!({"program": "sudo", "use": "sudo_password", "target": {"user": "root"},
            "command": "apt upgrade", "workdir": "/home/alice", "purpose": "update packages",
            "expects": "password prompt", "undoable": "no"});
        let stored: Value =
            serde_json::from_str(&stored_local_use("sudo", LocalUseRequest::Program(&sudo)))
                .unwrap();
        assert_eq!(stored, sudo);
        let ssh = json!({"program": "ssh", "use": "ssh_sign",
            "target": {"user": "alice", "host": "127.0.0.1", "port": 22},
            "command": "ssh alice@127.0.0.1", "workdir": "/home/alice"});
        let stored: Value = serde_json::from_str(&stored_local_use(
            "signing:key",
            LocalUseRequest::Ssh {
                request: &ssh,
                fingerprint: "SHA256:fp",
            },
        ))
        .unwrap();
        let mut expected = ssh.clone();
        expected["key"] = json!({"credential_id": "signing:key", "fingerprint": "SHA256:fp"});
        assert_eq!(stored, expected);
    }

    /// A shape today's vault never stores is refused rather than written into a sample.
    #[test]
    #[should_panic(expected = "not a valid local-use request")]
    fn stored_local_use_refuses_a_shape_the_vault_never_stores() {
        let curl = json!({"program": "curl", "use": "header", "target": "https://x.test",
            "command": "curl -H", "workdir": "/"});
        stored_local_use("sample", LocalUseRequest::Program(&curl));
    }
}
