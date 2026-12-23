//! Replay of Cingulate's published `vault-statements-v1` samples (produced by
//! `cingulate-statements` 0.1.0) against the vault's own statement and envelope readers.
//!
//! The vendored files in `tests/fixtures/cingulate/vault-statements-v1/` are copied
//! byte for byte from the published set (`tag` = `vault-statements-v1`). `SHA256SUMS`
//! is pinned by its SHA-256 and pins every other file in the folder.
//!
//! How the vault reads a statement: it mints canonical JSON statement bytes and, when
//! an answer arrives, rebuilds the expected statement from the request's stored
//! columns and compares (or checks the statement's members with `agent_secret`
//! validators). It has no separate struct deserializer for these tags. The per-version
//! check below therefore calls the exact builders and validators the live answer paths
//! call, up to the point where a signature or a stored request row is required:
//! - use v1-v4 and local v1-v2: `use_statement_mode`, `SecretScope::from_columns`,
//!   `LocalUse::from_value`, and the builders `secret_approval_item_tx` /
//!   `secret_local_approval_item_tx` compare against (`store_secret_approval.rs`),
//!   with `fleet_approval_statement` / `fleet_local_approval_statement` for fleet cards.
//! - flow v1-v3: `flow_approval_statement_for_asker` (`secret_flow_approval_item_tx`).
//! - flow-credential / flow-connect v1-v2: `credential_flow_approval_statement`
//!   (`check_entry_approval`'s `matches_mode` check in `store_flow_entry_approval.rs`).
//! - vault access: `AccessTarget::statement` (`access_approval_check`), plus
//!   `validate_display_name` and `valid_enrollment_name` from `preflight_enrollment`.

use super::desktop::ApprovalAuthority;
use super::phone;
use crate::agent_secret::{
    self, ApprovalEnvelope, CredentialFlowUse, FlowCredentialSelector, FlowIdentity, LocalUse,
    SecretScope, SecretSender, SecretUse, UseTarget, FLOW_SECRET_PENDING_LIFETIME_LIMIT_MS,
    MAX_SECRET_JSON_INTEGER, SECRET_ISSUE_SKEW_LIMIT_MS, SECRET_PENDING_LIFETIME_LIMIT_MS,
};
use crate::audit::{AuditCtx, AuditOp};
use crate::broker_action::{
    valid_ulid as broker_valid_ulid, BrokerActionEnvelope, BROKER_ACTION_ENVELOPE_VERSION,
};
use crate::enrollment::{
    is_lower_hex_32, valid_enrollment_name, RequestedGrant, RequestedGrantSelector,
};
use crate::federation::{ApproverClass, SELF_MEMBER_SETTING};
use crate::gh_manifest::{ManifestBindingEnvelope, MANIFEST_BINDING_ENVELOPE_V1_TAG};
use crate::store::access_approval::parse_desktop_access_envelope;
use crate::store::access_request::AccessTarget;
use crate::store::flow_entries::FlowProvider;
use crate::store::{
    sha256_hex_of_bytes, taxonomy_tests::rig, EncryptedStore, GrantOperation, SelectorKind,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use claustrum_providers::catalog::PROVIDER_CATALOG;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// SHA-256 of `SHA256SUMS` in Cingulate's published `vault-statements-v1` set.
const SUMS_SHA256: &str = "017598610bba5931886e22ae5cb4bbec9018cc8216a3fd8472e4fcd97b17b225";
const SAMPLE_DIR: &str = "tests/fixtures/cingulate/vault-statements-v1";

/// The six statements in `statements.json` that the vault's own per-version check
/// refuses, with the vault's reason for each.
///
/// Each of these six carries values the vault itself never writes into a statement
/// it files: a forwarded SSH duration list the vault's local builder never emits, a
/// space in `credential.name` or `connect.name`, a display label rather than a
/// catalog key in `connect.provider`, or a site-login `origin` destination on a
/// connection statement. Because the vault only ever files its own statements on the
/// cards it sends to a phone, no phone answering a vault card ever receives them, so
/// the library's ability to read them for display is harmless.
const VAULT_REFUSED_STATEMENTS: [(&str, &str); 6] = [
    (
        "local-v1-ssh-asked-from-another-computer",
        "local_approval_statement gives SSH durations [once, hour, session], not [once]; the vault's rebuilt statement differs",
    ),
    (
        "flow-credential-v1",
        "credential.name \"GitHub key\" fails validate_name (spaces are not allowed), so credential_flow_approval_statement returns InvalidParams",
    ),
    (
        "flow-credential-v2",
        "credential.name \"GitHub key\" fails validate_name (spaces are not allowed), so credential_flow_approval_statement returns InvalidParams",
    ),
    (
        "flow-connect-v1",
        "connect.name \"Work mail\" fails validate_name, and connect.provider \"Example Mail\" is a label rather than a vault catalog key",
    ),
    (
        "flow-connect-v1-login",
        "connect.name \"Work mail\" fails validate_name, provider is not a catalog key, and use is {origin} rather than {host, location, methods, path_prefix}",
    ),
    (
        "flow-connect-v2",
        "connect.name \"Work mail\" fails validate_name, and connect.provider \"Example Mail\" is a label rather than a vault catalog key",
    ),
];

/// `(statement version tag, total cases, accepted by vault)` for `statements.json`.
/// Pinning both numbers per version makes a skipped case or an unexpected refusal
/// fail the test.
const EXPECTED_STATEMENTS_BY_VERSION: [(&str, usize, usize); 14] = [
    ("ck-secret-use-statement/v1", 5, 5),
    ("ck-secret-use-statement/v2", 1, 1),
    ("ck-secret-use-statement/v3", 3, 3),
    ("ck-secret-use-statement/v4", 3, 3),
    ("ck-secret-local-use-statement/v1", 3, 2),
    ("ck-secret-local-use-statement/v2", 2, 2),
    ("ck-secret-flow-statement/v1", 2, 2),
    ("ck-secret-flow-statement/v2", 1, 1),
    ("ck-secret-flow-statement/v3", 3, 3),
    ("ck-secret-flow-credential-statement/v1", 1, 0),
    ("ck-secret-flow-credential-statement/v2", 1, 0),
    ("ck-secret-flow-connect-statement/v1", 2, 0),
    ("ck-secret-flow-connect-statement/v2", 1, 0),
    ("ck-vault-access-statement/v1", 4, 4),
];

/// Entries of `refusals.json` -> `statements` that the vault's statement reader does
/// accept: their refusal by `cingulate-statements` comes only from a rule of the
/// library itself, not from a rule the vault enforces on statement bytes.
/// `(case name, library error code, reason)` is pinned together with counts below.
const LIBRARY_ONLY_STATEMENT_REFUSALS: [(&str, &str, &str); 3] = [
    (
        "a-deletion-is-not-read-by-this-version",
        "unknown_version",
        "the library's statement reader covers only its 14 use/flow/access statement versions and omits ck-secret-delete-statement/v1, which the vault reads and executes in its delete approval path",
    ),
    (
        "the-vault-asks-itself",
        "form",
        "the library refuses asking_member_id equal to member_id on a card (form); the vault compares asking_member_id with the stored request column and rebuilds matching statement bytes, which this statement does",
    ),
    (
        "vault-access-for-two-hours",
        "vault_access",
        "the library enforces a one-hour expires_at_ms - issued_at_ms span on vault-access statements; the vault sets expires_at_ms when filing (MAX_ACCESS_REQUEST_AGE_MS in store_access_request.rs) and on answers checks stored expires_at_ms and stored statement bytes rather than a lifetime span",
    ),
];

fn sample_file(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(SAMPLE_DIR)
            .join(name),
    )
    .unwrap_or_else(|e| panic!("read sample {name}: {e}"))
}

fn sums_digest(name: &str) -> String {
    let sums = String::from_utf8(sample_file("SHA256SUMS")).unwrap();
    sums.lines()
        .find_map(|line| {
            let (digest, file) = line.split_once("  ")?;
            (file == name).then(|| digest.to_owned())
        })
        .unwrap_or_else(|| panic!("SHA256SUMS lists {name}"))
}

fn pinned_bytes(name: &str) -> Vec<u8> {
    let sums = sample_file("SHA256SUMS");
    assert_eq!(
        sha256_hex_of_bytes(&sums),
        SUMS_SHA256,
        "SHA256SUMS bytes changed"
    );
    let bytes = sample_file(name);
    assert_eq!(
        sha256_hex_of_bytes(&bytes),
        sums_digest(name),
        "{name} differs from its pinned SHA-256"
    );
    bytes
}

fn pinned_json(name: &str) -> Value {
    serde_json::from_slice(&pinned_bytes(name)).unwrap()
}

fn unb64(text: &str) -> Vec<u8> {
    let bytes = URL_SAFE_NO_PAD.decode(text).expect("unpadded base64url");
    assert_eq!(
        URL_SAFE_NO_PAD.encode(&bytes),
        text,
        "non-canonical base64url"
    );
    bytes
}

fn canonical_bytes(value: &Value) -> Vec<u8> {
    let mut value = value.clone();
    value.sort_all_objects();
    serde_json::to_vec(&value).unwrap()
}

/// Decode a statement's `use` block into a `SecretScope` with `from_columns`, the
/// decoder `secret_approval_item_tx` uses on the secret row's columns.
fn scope_from_statement_use(kind: &str, use_value: &Value) -> Result<SecretScope, String> {
    let result = match kind {
        "agent_api_key" if use_value.get("rules").is_some() => {
            let raw = serde_json::to_string(&use_value["rules"]).unwrap();
            SecretScope::from_columns(
                "agent_api_key",
                None,
                None,
                use_value["location"].as_str(),
                None,
                Some(&raw),
            )
        }
        "agent_api_key" => SecretScope::from_columns(
            "agent_api_key",
            use_value["host"].as_str(),
            use_value["path_prefix"].as_str(),
            use_value["location"].as_str(),
            None,
            None,
        ),
        "site_login" if use_value.get("origins").is_some() => {
            let raw = serde_json::to_string(&use_value["origins"]).unwrap();
            SecretScope::from_columns("site_login", None, None, None, None, Some(&raw))
        }
        "site_login" => SecretScope::from_columns(
            "site_login",
            None,
            None,
            None,
            use_value["origin"].as_str(),
            None,
        ),
        other => return Err(format!("unknown secret kind {other} for scope")),
    };
    result.map_err(|e| format!("SecretScope::from_columns refused scope ({e:?})"))
}

/// The local-use request members present on a statement, as `local_use` in
/// `store_fleet_agent_answers.rs` collects them for `LocalUse::from_value`.
fn local_members(value: &Value) -> Value {
    let mut members = Map::new();
    for key in [
        "program", "use", "target", "command", "workdir", "purpose", "expects", "undoable",
    ] {
        if let Some(v) = value.get(key) {
            members.insert(key.to_owned(), v.clone());
        }
    }
    Value::Object(members)
}

fn request_expiry(value: &Value) -> Result<i64, String> {
    let raw = value["request_expires_at_ms"]
        .as_u64()
        .filter(|n| *n <= MAX_SECRET_JSON_INTEGER)
        .ok_or_else(|| "request_expires_at_ms not a safe nonnegative integer".to_owned())?;
    i64::try_from(raw).map_err(|_| "request_expires_at_ms overflow".into())
}

fn asking_member_of(value: &Value) -> Result<&str, String> {
    value.get("asking_member_id").map_or(Ok(""), |a| {
        a.as_str()
            .ok_or_else(|| "asking_member_id present and not string".to_owned())
    })
}

fn asking_scope_of(value: &Value) -> Result<agent_secret::AskingScope, String> {
    let scope = &value["scope"];
    let epoch = scope["epoch"]
        .as_u64()
        .filter(|e| *e <= MAX_SECRET_JSON_INTEGER)
        .ok_or_else(|| "scope.epoch not a safe integer".to_owned())?;
    Ok(agent_secret::AskingScope {
        owner: scope["owner"]
            .as_str()
            .ok_or_else(|| "scope.owner missing".to_owned())?
            .into(),
        kind: scope["kind"]
            .as_str()
            .ok_or_else(|| "scope.kind missing".to_owned())?
            .into(),
        scope_ref: scope["ref"]
            .as_str()
            .ok_or_else(|| "scope.ref missing".to_owned())?
            .into(),
        epoch,
    })
}

fn is_vault_ulid(id: &str) -> bool {
    id.len() == 26
        && id.as_bytes()[0] <= b'7'
        && id
            .bytes()
            .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
}

/// Run the vault's strict per-version statement check on statement bytes without
/// needing a signature or a stored request row. `Ok(())` means the statement bytes
/// are canonical and match what the vault's own builder/validator for that version
/// produces from the statement's fields.
fn vault_statement_reader(store: &EncryptedStore, bytes: &[u8]) -> Result<(), String> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|e| format!("JSON parse failed: {e}"))?;
    let v = value["v"]
        .as_str()
        .ok_or_else(|| "missing string v".to_owned())?;
    let text = |key: &str| {
        value
            .get(key)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("missing string {key}"))
    };
    let request_id = text("request_id")?;

    match v {
        "ck-secret-use-statement/v1"
        | "ck-secret-use-statement/v2"
        | "ck-secret-use-statement/v3"
        | "ck-secret-use-statement/v4" => {
            let member = text("member_id")?;
            let expiry = request_expiry(&value)?;
            let asking_member = asking_member_of(&value)?;
            let mode = agent_secret::use_statement_mode(&value)
                .ok_or_else(|| "use_statement_mode returned None".to_owned())?;
            if !is_vault_ulid(request_id) {
                return Err(format!("request_id {request_id} is not a vault ULID"));
            }
            if !crate::federation::valid_member_id(member) {
                return Err(format!("member_id {member} is not a valid member id"));
            }
            if value
                .get("asking_member_id")
                .is_some_and(|a| !a.is_string())
            {
                return Err("asking_member_id present and not string".into());
            }
            let secret = &value["secret"];
            let secret_kind = secret["kind"]
                .as_str()
                .ok_or_else(|| "secret.kind missing".to_owned())?;
            let scope = scope_from_statement_use(secret_kind, &value["use"])?;
            let name = secret["name"]
                .as_str()
                .ok_or_else(|| "secret.name missing".to_owned())?;
            agent_secret::validate_name(name)
                .map_err(|e| format!("validate_name({name}) failed: {e:?}"))?;
            if scope.kind() != secret_kind {
                return Err(format!(
                    "scope kind {} differs from secret.kind {secret_kind}",
                    scope.kind()
                ));
            }
            let incarnation = secret["incarnation"]
                .as_str()
                .ok_or_else(|| "secret.incarnation missing".to_owned())?;
            let coverage = value["coverage"]
                .as_str()
                .ok_or_else(|| "coverage missing or not string".to_owned())?;
            if !matches!(coverage, "scope" | "agent_and_workers") {
                return Err(format!(
                    "coverage {coverage} is not scope or agent_and_workers"
                ));
            }
            let agent_id = value.get("agent_id").and_then(Value::as_str);
            let expected = if mode == agent_secret::UseStatementMode::Fleet {
                let call = SecretUse {
                    name: name.into(),
                    sender: SecretSender::Aft,
                    scope: asking_scope_of(&value)?,
                    worker_parent: None,
                    coverage: coverage.into(),
                    agent_id: agent_id.map(str::to_owned),
                    target: UseTarget::ApiKey {
                        scheme: "https".into(),
                        host: String::new(),
                        port: 443,
                        path: "/".into(),
                        query: None,
                    },
                };
                agent_secret::fleet_approval_statement(
                    request_id,
                    member,
                    incarnation,
                    &call,
                    &scope,
                    expiry,
                )
                .map_err(|e| format!("fleet_approval_statement failed: {e:?}"))?
            } else {
                agent_secret::approval_statement_for_asker(
                    request_id,
                    member,
                    incarnation,
                    agent_secret::AgentApprovalSubject {
                        name,
                        scope: &asking_scope_of(&value)?,
                        coverage,
                        agent_id,
                    },
                    &scope,
                    expiry,
                    asking_member,
                )
            };
            let expected_bytes = serde_json::to_vec(&expected).unwrap();
            if expected_bytes != bytes {
                return Err("use statement bytes differ from vault rebuilt statement bytes".into());
            }
            Ok(())
        }
        "ck-secret-local-use-statement/v1" | "ck-secret-local-use-statement/v2" => {
            let member = text("member_id")?;
            let expiry = request_expiry(&value)?;
            let asking_member = asking_member_of(&value)?;
            let mode = agent_secret::use_statement_mode(&value)
                .ok_or_else(|| "use_statement_mode returned None".to_owned())?;
            if !is_vault_ulid(request_id) {
                return Err(format!("request_id {request_id} is not a vault ULID"));
            }
            let local = LocalUse::from_value(&local_members(&value))
                .map_err(|e| format!("LocalUse::from_value failed: {e:?}"))?;
            let (name, incarnation, fingerprint) = if local.is_ssh() {
                let key = value
                    .get("key")
                    .ok_or_else(|| "ssh statement missing key".to_owned())?;
                (
                    key["credential_id"]
                        .as_str()
                        .ok_or_else(|| "key.credential_id missing".to_owned())?,
                    key["incarnation"]
                        .as_str()
                        .ok_or_else(|| "key.incarnation missing".to_owned())?,
                    Some(
                        key["fingerprint"]
                            .as_str()
                            .ok_or_else(|| "key.fingerprint missing".to_owned())?,
                    ),
                )
            } else {
                (
                    value["secret"]["name"]
                        .as_str()
                        .ok_or_else(|| "secret.name missing".to_owned())?,
                    value["secret"]["incarnation"]
                        .as_str()
                        .ok_or_else(|| "secret.incarnation missing".to_owned())?,
                    None,
                )
            };
            let call = SecretUse {
                name: name.into(),
                sender: SecretSender::Aft,
                scope: asking_scope_of(&value)?,
                worker_parent: None,
                coverage: value["coverage"]
                    .as_str()
                    .ok_or_else(|| "coverage missing".to_owned())?
                    .into(),
                agent_id: value
                    .get("agent_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                target: UseTarget::LocalProgram(local.clone()),
            };
            let expected = if mode == agent_secret::UseStatementMode::Fleet {
                agent_secret::fleet_local_approval_statement(
                    request_id,
                    member,
                    incarnation,
                    &call,
                    &local,
                    fingerprint,
                    expiry,
                )
            } else {
                agent_secret::local_approval_statement(
                    request_id,
                    member,
                    incarnation,
                    &call,
                    &local,
                    fingerprint,
                    expiry,
                    asking_member,
                )
            }
            .map_err(|e| format!("local statement builder failed: {e:?}"))?;
            // `secret_local_approval_item_tx` compares the parsed statement value.
            if value != expected {
                return Err("local statement differs from vault rebuilt local statement".into());
            }
            Ok(())
        }
        "ck-secret-flow-statement/v1"
        | "ck-secret-flow-statement/v2"
        | "ck-secret-flow-statement/v3" => {
            let member = text("member_id")?;
            let expiry = request_expiry(&value)?;
            let asking_member = asking_member_of(&value)?;
            if !is_vault_ulid(request_id) {
                return Err(format!("request_id {request_id} is not a vault ULID"));
            }
            let flow: FlowIdentity = serde_json::from_value(value["flow"].clone())
                .map_err(|e| format!("FlowIdentity decode failed: {e}"))?;
            let methods: Option<Vec<String>> = value["use"]
                .get("methods")
                .map(|m| {
                    serde_json::from_value(m.clone())
                        .map_err(|e| format!("methods not string list: {e}"))
                })
                .transpose()?;
            if let Some(methods) = &methods {
                if agent_secret::sorted_flow_methods(methods).as_ref() != Ok(methods) {
                    return Err("flow methods are not sorted unique uppercase methods".into());
                }
            }
            let secret = &value["secret"];
            let secret_kind = secret["kind"]
                .as_str()
                .ok_or_else(|| "secret.kind missing".to_owned())?;
            let scope = scope_from_statement_use(secret_kind, &value["use"])?;
            let name = secret["name"]
                .as_str()
                .ok_or_else(|| "secret.name missing".to_owned())?;
            let incarnation = secret["incarnation"]
                .as_str()
                .ok_or_else(|| "secret.incarnation missing".to_owned())?;
            let expected = agent_secret::flow_approval_statement_for_asker(
                request_id,
                member,
                incarnation,
                name,
                &flow,
                &scope,
                methods.as_deref(),
                expiry,
                asking_member,
            )
            .map_err(|e| format!("flow_approval_statement_for_asker failed: {e:?}"))?;
            if serde_json::to_vec(&expected).unwrap() != bytes {
                return Err(
                    "flow statement bytes differ from vault rebuilt statement bytes".into(),
                );
            }
            Ok(())
        }
        "ck-secret-flow-credential-statement/v1"
        | "ck-secret-flow-credential-statement/v2"
        | "ck-secret-flow-connect-statement/v1"
        | "ck-secret-flow-connect-statement/v2" => {
            let member = text("member_id")?;
            let expiry = request_expiry(&value)?;
            if !is_vault_ulid(request_id) {
                return Err(format!("request_id {request_id} is not a vault ULID"));
            }
            let flow: FlowIdentity = serde_json::from_value(value["flow"].clone())
                .map_err(|e| format!("FlowIdentity decode failed: {e}"))?;
            let fleet = v.ends_with("/v2");
            let (name, selector) = if let Some(c) = value.get("credential") {
                (
                    c["name"]
                        .as_str()
                        .ok_or_else(|| "credential.name missing".to_owned())?,
                    FlowCredentialSelector::Credential {
                        id: c["id"]
                            .as_str()
                            .ok_or_else(|| "credential.id missing".to_owned())?,
                        incarnation: c["incarnation"]
                            .as_str()
                            .ok_or_else(|| "credential.incarnation missing".to_owned())?,
                        fleet,
                    },
                )
            } else if let Some(c) = value.get("connect") {
                (
                    c["name"]
                        .as_str()
                        .ok_or_else(|| "connect.name missing".to_owned())?,
                    FlowCredentialSelector::Connect {
                        provider: c["provider"]
                            .as_str()
                            .ok_or_else(|| "connect.provider missing".to_owned())?,
                        connect_ref: c["connect_ref"]
                            .as_str()
                            .ok_or_else(|| "connect.connect_ref missing".to_owned())?,
                        fleet,
                    },
                )
            } else {
                return Err("neither credential nor connect member present".into());
            };
            let use_v = &value["use"];
            let methods: Vec<String> = match use_v.get("methods") {
                Some(m) => serde_json::from_value(m.clone())
                    .map_err(|e| format!("methods decode failed: {e}"))?,
                None => Vec::new(),
            };
            let scope = CredentialFlowUse {
                host: use_v["host"].as_str().unwrap_or(""),
                location: use_v["location"].as_str().unwrap_or(""),
                methods: &methods,
                path_prefix: use_v["path_prefix"].as_str().unwrap_or(""),
            };
            let expected = agent_secret::credential_flow_approval_statement(
                request_id, member, &flow, name, selector, scope, expiry,
            )
            .map_err(|e| format!("credential_flow_approval_statement failed: {e:?}"))?;
            if expected != bytes {
                return Err("entry statement bytes differ from vault rebuilt bytes".into());
            }
            Ok(())
        }
        "ck-vault-access-statement/v1" => {
            if !is_lower_hex_32(request_id) {
                return Err(format!(
                    "vault access request_id {request_id} is not 64 lower hex"
                ));
            }
            let issued = value["issued_at_ms"]
                .as_i64()
                .ok_or_else(|| "issued_at_ms not i64".to_owned())?;
            let exp = value["expires_at_ms"]
                .as_i64()
                .ok_or_else(|| "expires_at_ms not i64".to_owned())?;
            let op_sha256 = text("op_sha256")?;
            let kind = text("kind")?;
            let principal = text("principal")?;
            let arr = value["grants"]
                .as_array()
                .ok_or_else(|| "grants not array".to_owned())?;
            let mut grants = Vec::new();
            for g in arr {
                let operation: GrantOperation = serde_json::from_value(g["operation"].clone())
                    .map_err(|e| format!("grant operation decode failed: {e}"))?;
                let selector = g["selector"]
                    .as_str()
                    .ok_or_else(|| "grant selector missing".to_owned())?
                    .to_owned();
                let selector = match g["selector_kind"].as_str().unwrap_or("") {
                    "category" => RequestedGrantSelector::Category(selector),
                    "exact" => RequestedGrantSelector::Exact(selector),
                    other => return Err(format!("unknown selector_kind {other}")),
                };
                grants.push(RequestedGrant {
                    selector,
                    operation,
                });
            }
            if let Some(computer) = value.get("computer").and_then(Value::as_str) {
                if !crate::federation::valid_member_id(computer) {
                    return Err(format!("computer {computer} is not a valid member id"));
                }
            }
            // `preflight_enrollment` checks these before `access_approval_check`
            // rebuilds the statement.
            if let Some(display_name) = value.get("display_name") {
                let display_name = display_name
                    .as_str()
                    .ok_or_else(|| "display_name present and not string".to_owned())?;
                crate::display_name::validate_display_name(display_name)
                    .map_err(|e| format!("validate_display_name refused: {e}"))?;
            }
            let target = if kind == "enroll" {
                let proposed_name = value["proposed_name"]
                    .as_str()
                    .ok_or_else(|| "proposed_name missing".to_owned())?
                    .to_owned();
                let final_name = value["final_name"]
                    .as_str()
                    .ok_or_else(|| "final_name missing".to_owned())?;
                if !valid_enrollment_name(final_name) {
                    return Err(format!(
                        "final_name {final_name} is not a valid enrollment name"
                    ));
                }
                let display_name = value["display_name"].as_str().map(str::to_owned);
                AccessTarget::Enroll {
                    request_id,
                    proposed_name,
                    final_name,
                    display_name,
                    created_at_ms: issued,
                    grants,
                }
            } else if kind == "grant" {
                let (principal_kind, principal_id) = principal
                    .split_once(':')
                    .ok_or_else(|| format!("principal {principal} has no kind prefix"))?;
                if arr.len() != 1 {
                    return Err("grant statement grants length is not 1".into());
                }
                let selector_kind: SelectorKind =
                    serde_json::from_value(arr[0]["selector_kind"].clone())
                        .map_err(|e| format!("selector_kind decode: {e}"))?;
                let operation: GrantOperation = serde_json::from_value(arr[0]["operation"].clone())
                    .map_err(|e| format!("operation decode: {e}"))?;
                AccessTarget::Grant {
                    principal_kind,
                    principal_id,
                    principal_enrollment_id: None,
                    selector_kind,
                    selector: arr[0]["selector"]
                        .as_str()
                        .ok_or_else(|| "grant selector missing".to_owned())?,
                    operation,
                }
            } else {
                return Err(format!("unknown vault access kind {kind}"));
            };
            let expected = store
                .store
                .with_conn(|conn| {
                    if let Some(computer) = value.get("computer").and_then(Value::as_str) {
                        conn.execute(
                            "INSERT OR REPLACE INTO settings (name, value, updated_at_ms) VALUES (?1, ?2, 0)",
                            rusqlite::params![SELF_MEMBER_SETTING, computer],
                        )?;
                    } else {
                        conn.execute("DELETE FROM settings WHERE name=?1", [SELF_MEMBER_SETTING])?;
                    }
                    target.statement(conn, request_id, op_sha256, issued, exp)
                })
                .map_err(|e| format!("AccessTarget::statement failed: {e}"))?;
            if expected != bytes {
                return Err(
                    "access statement bytes differ from vault AccessTarget::statement".into(),
                );
            }
            Ok(())
        }
        // The vault's delete approval path (`secret_approval_item_tx` with `delete = true`)
        // reads `ck-secret-delete-statement/v1` and compares `agent_secret::delete_statement`.
        "ck-secret-delete-statement/v1" => {
            let secret = &value["secret"];
            let expected = agent_secret::delete_statement(
                request_id,
                text("member_id")?,
                secret["name"]
                    .as_str()
                    .ok_or_else(|| "secret.name missing".to_owned())?,
                secret["kind"]
                    .as_str()
                    .ok_or_else(|| "secret.kind missing".to_owned())?,
                secret["incarnation"]
                    .as_str()
                    .ok_or_else(|| "secret.incarnation missing".to_owned())?,
                request_expiry(&value)?,
            );
            if serde_json::to_vec(&expected).unwrap() != bytes {
                return Err("delete statement differs from vault delete_statement".into());
            }
            Ok(())
        }
        other => Err(format!("no vault statement reader for tag {other}")),
    }
}

enum VaultEnvelope {
    Secret(ApprovalEnvelope),
    Access(BrokerActionEnvelope),
    Manifest(ManifestBindingEnvelope),
    Broker(BrokerActionEnvelope),
}

/// The envelope readers the live answer routes call: `ApprovalEnvelope` for secret
/// approvals (`secret_approval_tx`), `parse_desktop_access_envelope` (which wraps
/// `BrokerActionEnvelope::parse_canonical` with the vault-access tag) for access
/// approvals, `ManifestBindingEnvelope` for manifest approvals, and
/// `BrokerActionEnvelope` for one-time broker actions.
fn vault_envelope_reader(
    bytes: &[u8],
    fingerprint: &str,
) -> Result<VaultEnvelope, agent_secret::SecretError> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|_| agent_secret::SecretError::ApprovalInvalid)?;
    let tag = value["v"]
        .as_str()
        .ok_or(agent_secret::SecretError::ApprovalInvalid)?
        .as_bytes();
    if tag == agent_secret::USE_ENVELOPE_TAG {
        return ApprovalEnvelope::parse_canonical(bytes, fingerprint).map(VaultEnvelope::Secret);
    }
    if tag == b"ck-vault-access-envelope/v1" {
        return parse_desktop_access_envelope(bytes, fingerprint).map(VaultEnvelope::Access);
    }
    if tag == MANIFEST_BINDING_ENVELOPE_V1_TAG {
        return ManifestBindingEnvelope::parse_canonical(bytes, fingerprint)
            .map(VaultEnvelope::Manifest);
    }
    if tag == BROKER_ACTION_ENVELOPE_VERSION {
        return BrokerActionEnvelope::parse_canonical(
            bytes,
            fingerprint,
            BROKER_ACTION_ENVELOPE_VERSION,
            broker_valid_ulid,
        )
        .map(VaultEnvelope::Broker);
    }
    Err(agent_secret::SecretError::ApprovalInvalid)
}

/// The `grant_expires_at_ms` the live item checks require for `duration` at
/// `issued_at_ms` (`secret_approval_item_tx` in `store_secret_approval.rs`).
fn expected_grant_expiry(duration: &str, issued_at_ms: u64) -> Option<u64> {
    match duration {
        "once" => issued_at_ms.checked_add(600_000),
        "hour" => issued_at_ms.checked_add(3_600_000),
        "session" => issued_at_ms.checked_add(86_400_000),
        "permanent" | "version" => Some(0),
        _ => None,
    }
}

#[test]
fn vendored_corpus_is_unchanged_and_pinned_by_sha256sums() {
    let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(SAMPLE_DIR);
    let mut files: Vec<String> = std::fs::read_dir(&folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    assert_eq!(
        files,
        [
            "README.md",
            "SHA256SUMS",
            "envelopes.json",
            "refusals.json",
            "statements.json",
        ]
    );

    let sums = sample_file("SHA256SUMS");
    assert_eq!(
        sha256_hex_of_bytes(&sums),
        SUMS_SHA256,
        "SHA256SUMS bytes changed"
    );
    let sums = String::from_utf8(sums).unwrap();
    let mut listed: Vec<&str> = Vec::new();
    for line in sums.lines() {
        let (digest, name) = line.split_once("  ").unwrap();
        assert_eq!(sha256_hex_of_bytes(&sample_file(name)), digest, "{name}");
        listed.push(name);
    }
    // Every file beside SHA256SUMS is covered, so no vendored byte is unpinned.
    assert_eq!(
        listed,
        [
            "README.md",
            "envelopes.json",
            "refusals.json",
            "statements.json"
        ]
    );
}

#[test]
fn statements_replay_through_vault_readers_with_pinned_per_version_counts() {
    let doc = pinned_json("statements.json");
    assert_eq!(doc["tag"], "vault-statements-v1");
    let cases = doc["cases"].as_array().unwrap();
    let (_root, store) = rig("cingulate-vault-stmts", 81);

    let mut seen_names = BTreeSet::new();
    let mut seen_refused = BTreeSet::new();
    let mut by_version: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut total_accepted = 0usize;

    for case in cases {
        let name = case["name"].as_str().unwrap();
        assert!(
            seen_names.insert(name.to_owned()),
            "duplicate case name {name}"
        );
        let v = case["v"].as_str().unwrap();
        let bytes = unb64(case["statement_b64url"].as_str().unwrap());
        assert_eq!(
            sha256_hex_of_bytes(&bytes),
            case["sha256"].as_str().unwrap(),
            "{name}: statement sha256"
        );
        let decoded: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decoded["v"].as_str().unwrap(), v, "{name}: case v tag");

        let outcome = vault_statement_reader(&store, &bytes);
        let counts = by_version.entry(v.to_owned()).or_insert((0, 0));
        counts.0 += 1;
        if let Some((_, reason)) = VAULT_REFUSED_STATEMENTS.iter().find(|(n, _)| *n == name) {
            assert!(
                outcome.is_err(),
                "{name}: expected vault to refuse ({reason}), but the vault accepted it"
            );
            seen_refused.insert(name.to_owned());
        } else {
            outcome.unwrap_or_else(|e| panic!("{name}: vault refused sample statement: {e}"));
            counts.1 += 1;
            total_accepted += 1;
        }
    }

    assert_eq!(
        seen_refused.len(),
        VAULT_REFUSED_STATEMENTS.len(),
        "every pinned vault refusal must name a case present in statements.json"
    );
    assert_eq!(cases.len(), 32);
    assert_eq!(total_accepted, 26);
    assert_eq!(seen_refused.len(), 6);
    assert_eq!(by_version.len(), EXPECTED_STATEMENTS_BY_VERSION.len());
    for (version, total, accepted) in EXPECTED_STATEMENTS_BY_VERSION {
        assert_eq!(
            by_version.get(version).copied(),
            Some((total, accepted)),
            "{version} (total, accepted) counts"
        );
    }
}

/// The refused credential and connection statements carry labels the vault never
/// files (spaces in `name`, display label in `provider`). Replacing only those labels
/// with a vault-valid name and catalog key must make the same statement pass the
/// vault's builder check, so all four entry statement versions really round-trip.
#[test]
fn entry_statement_counterparts_with_valid_labels_pass_vault_statement_check() {
    let doc = pinned_json("statements.json");
    let (_root, store) = rig("cingulate-vault-counterparts", 82);
    for (name, new_name, new_provider) in [
        ("flow-credential-v1", "github-key", None),
        ("flow-credential-v2", "github-key", None),
        ("flow-connect-v1", "work-mail", Some("openai")),
        ("flow-connect-v2", "work-mail", Some("openai")),
    ] {
        assert!(
            agent_secret::validate_name(new_name).is_ok(),
            "{name}: {new_name}"
        );
        if let Some(provider) = new_provider {
            assert!(
                FlowProvider::by_key(PROVIDER_CATALOG, provider).is_some(),
                "{name}: {provider} is not a catalog key"
            );
        }
        let case = doc["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("missing case {name}"));
        let mut statement: Value =
            serde_json::from_slice(&unb64(case["statement_b64url"].as_str().unwrap())).unwrap();
        if statement.get("credential").is_some() {
            statement["credential"]["name"] = json!(new_name);
        } else {
            statement["connect"]["name"] = json!(new_name);
            if let Some(provider) = new_provider {
                statement["connect"]["provider"] = json!(provider);
            }
        }
        let bytes = canonical_bytes(&statement);
        vault_statement_reader(&store, &bytes).unwrap_or_else(|e| {
            panic!("{name} counterpart with valid labels was refused by vault: {e}")
        });
    }
}

#[test]
fn envelopes_replay_through_vault_readers_and_bind_statement_items() {
    let doc = pinned_json("envelopes.json");
    assert_eq!(doc["tag"], "vault-statements-v1");
    let cases = doc["cases"].as_array().unwrap();

    let mut seen_names = BTreeSet::new();
    let mut tag_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut duration_counts: BTreeMap<Option<String>, usize> = BTreeMap::new();

    for case in cases {
        let name = case["name"].as_str().unwrap();
        assert!(
            seen_names.insert(name.to_owned()),
            "duplicate envelope case {name}"
        );
        let bytes = unb64(case["envelope_b64url"].as_str().unwrap());
        assert_eq!(
            sha256_hex_of_bytes(&bytes),
            case["sha256"].as_str().unwrap(),
            "{name}: envelope sha256"
        );
        let raw: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            raw["issued_at_ms"].as_u64().unwrap(),
            case["issued_at_ms"].as_u64().unwrap(),
            "{name}: case issued_at_ms matches envelope"
        );
        let tag = raw["v"].as_str().unwrap().to_owned();
        let fingerprint = raw["device_fingerprint"].as_str().unwrap();

        // Both `parse_canonical` and the approval authority wrapper accept every secret envelope.
        if tag.as_bytes() == agent_secret::USE_ENVELOPE_TAG {
            assert!(
                ApprovalAuthority::DesktopConfirmed { computer: "replay" }
                    .secret(&bytes, fingerprint)
                    .is_ok(),
                "{name}: desktop-confirmed envelope reader refused"
            );
            assert!(
                ApprovalAuthority::FleetDevice {
                    class: ApproverClass::App,
                    signature: &[],
                }
                .secret(&bytes, fingerprint)
                .is_ok(),
                "{name}: fleet-device envelope reader refused"
            );
        }

        let parsed = vault_envelope_reader(&bytes, fingerprint)
            .unwrap_or_else(|e| panic!("{name}: vault envelope reader refused: {e:?}"));
        *tag_counts.entry(tag.clone()).or_insert(0) += 1;
        *duration_counts
            .entry(
                case.get("duration")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            )
            .or_insert(0) += 1;

        match parsed {
            VaultEnvelope::Secret(envelope) => {
                assert_eq!(
                    envelope.v.as_bytes(),
                    agent_secret::USE_ENVELOPE_TAG,
                    "{name}"
                );
                assert_eq!(envelope.decision, "allow", "{name}");
                assert_eq!(
                    Some(envelope.duration.as_str()),
                    case.get("duration").and_then(Value::as_str),
                    "{name}: duration"
                );
                assert_eq!(
                    envelope.issued_at_ms,
                    case["issued_at_ms"].as_u64().unwrap(),
                    "{name}: issued_at_ms"
                );
                assert_eq!(envelope.device_fingerprint, fingerprint, "{name}");
                assert_eq!(
                    envelope.canonical_bytes().unwrap(),
                    bytes,
                    "{name}: canonical bytes"
                );

                let allowed = case["allowed"].as_array().unwrap();
                assert!(!allowed.is_empty(), "{name}: allowed positions non-empty");
                assert_eq!(envelope.items.len(), allowed.len(), "{name}: item count");
                assert_eq!(
                    allowed.len(),
                    raw["items"].as_array().unwrap().len(),
                    "{name}: selected item count"
                );
                for (position, item) in envelope.items.iter().enumerate() {
                    let card_index = allowed[position].as_u64().unwrap() as usize;
                    let card_item = &case["items"][card_index];
                    assert_eq!(
                        item.request_id,
                        card_item["request_id"].as_str().unwrap(),
                        "{name}: item {position} request_id"
                    );
                    let statement_bytes = unb64(card_item["statement_b64url"].as_str().unwrap());
                    assert_eq!(
                        item.statement_sha256,
                        sha256_hex_of_bytes(&statement_bytes),
                        "{name}: item {position} statement digest"
                    );
                    let statement: Value = serde_json::from_slice(&statement_bytes).unwrap();
                    assert_eq!(
                        statement["request_id"].as_str().unwrap(),
                        item.request_id,
                        "{name}: item {position} statement request_id"
                    );
                    // The live item checks require the envelope duration to be offered by the statement.
                    assert!(
                        statement["durations"]
                            .as_array()
                            .is_some_and(|durations| durations
                                .iter()
                                .any(|d| d.as_str() == Some(envelope.duration.as_str()))),
                        "{name}: item {position} duration {} offered by statement",
                        envelope.duration
                    );
                    assert_eq!(
                        expected_grant_expiry(&envelope.duration, envelope.issued_at_ms),
                        Some(envelope.grant_expires_at_ms),
                        "{name}: item {position} grant_expires_at_ms for {}",
                        envelope.duration
                    );

                    // Device kind follows the statement's mode: fleet statements are
                    // answered with the approval (consent) key, others with pairing.
                    if statement["mode"].as_str() == Some("fleet") {
                        assert_eq!(
                            case["device"]["approval_key"].as_str(),
                            Some(envelope.device_fingerprint.as_str()),
                            "{name}: fleet statement must use approval_key device"
                        );
                        assert!(
                            case["device"].get("pairing").is_none(),
                            "{name}: fleet statement device must not carry pairing"
                        );
                    } else {
                        assert_eq!(
                            case["device"]["pairing"].as_str(),
                            Some(envelope.device_fingerprint.as_str()),
                            "{name}: non-fleet statement must use pairing device"
                        );
                        assert!(
                            case["device"].get("approval_key").is_none(),
                            "{name}: non-fleet statement device must not carry approval_key"
                        );
                    }

                    // Issue window against the statement's expiry, as `secret_approval_item_tx`
                    // and `check_entry_approval` check it.
                    let expiry = statement["request_expires_at_ms"].as_i64().unwrap();
                    let lifetime = if statement["v"]
                        .as_str()
                        .unwrap()
                        .starts_with("ck-secret-flow-statement/")
                    {
                        FLOW_SECRET_PENDING_LIFETIME_LIMIT_MS
                    } else {
                        SECRET_PENDING_LIFETIME_LIMIT_MS
                    };
                    let issued = i64::try_from(envelope.issued_at_ms).unwrap();
                    assert!(
                        issued >= expiry - lifetime && issued < expiry,
                        "{name}: item {position} issued_at_ms inside request lifetime window"
                    );
                }
            }
            VaultEnvelope::Access(envelope) => {
                // Vault access has no `allowed` and no `duration` in the sample inputs.
                assert!(
                    case.get("allowed").is_none(),
                    "{name}: access has no allowed"
                );
                assert!(
                    case.get("duration").is_none(),
                    "{name}: access has no duration"
                );
                assert_eq!(raw["decision"].as_str().unwrap(), "allow", "{name}");
                assert_eq!(
                    raw["device_fingerprint"].as_str().unwrap(),
                    case["device"]["pairing"].as_str().unwrap(),
                    "{name}: access envelope uses pairing fingerprint"
                );
                assert!(case["device"].get("approval_key").is_none(), "{name}");
                let input_items = case["items"].as_array().unwrap();
                assert_eq!(
                    input_items.len(),
                    1,
                    "{name}: one statement per access envelope"
                );
                assert_eq!(
                    envelope.request_id,
                    input_items[0]["request_id"].as_str().unwrap(),
                    "{name}: access request_id"
                );
                assert_eq!(
                    envelope.issued_at_ms,
                    case["issued_at_ms"].as_u64().unwrap(),
                    "{name}: access issued_at_ms"
                );
                let statement_bytes = unb64(input_items[0]["statement_b64url"].as_str().unwrap());
                assert_eq!(
                    envelope.statement_sha256,
                    sha256_hex_of_bytes(&statement_bytes),
                    "{name}: access statement digest"
                );
                let statement: Value = serde_json::from_slice(&statement_bytes).unwrap();
                assert_eq!(
                    statement["request_id"].as_str().unwrap(),
                    envelope.request_id,
                    "{name}: access statement request_id"
                );
                let issued = i64::try_from(envelope.issued_at_ms).unwrap();
                assert!(
                    envelope.within_issue_window(issued),
                    "{name}: within issue window"
                );
                assert!(
                    envelope.within_issue_window(issued + SECRET_ISSUE_SKEW_LIMIT_MS),
                    "{name}: issue window inclusive at 120 s"
                );
                assert!(
                    !envelope.within_issue_window(issued + SECRET_ISSUE_SKEW_LIMIT_MS + 1),
                    "{name}: outside issue window at 120 s + 1 ms"
                );
                // `access_approval_check` compares `issued` with `created_at_ms` (the
                // statement's `issued_at_ms`) and the request's `expires_at_ms`.
                assert!(
                    issued >= statement["issued_at_ms"].as_i64().unwrap(),
                    "{name}"
                );
                assert!(
                    issued < statement["expires_at_ms"].as_i64().unwrap(),
                    "{name}"
                );
            }
            VaultEnvelope::Manifest(envelope) => {
                panic!(
                    "{name}: unexpected manifest envelope in corpus: {}",
                    envelope.proposal_id
                );
            }
            VaultEnvelope::Broker(envelope) => {
                panic!(
                    "{name}: unexpected one-time broker envelope in corpus: {}",
                    envelope.request_id
                );
            }
        }
    }

    assert_eq!(cases.len(), 32);
    assert_eq!(
        tag_counts,
        BTreeMap::from([
            ("ck-secret-use-envelope/v1".to_owned(), 30usize),
            ("ck-vault-access-envelope/v1".to_owned(), 2usize),
        ])
    );
    assert_eq!(
        duration_counts,
        BTreeMap::from([
            (Some("once".to_owned()), 8usize),
            (Some("hour".to_owned()), 4usize),
            (Some("session".to_owned()), 6usize),
            (Some("permanent".to_owned()), 3usize),
            (Some("version".to_owned()), 9usize),
            (None, 2usize),
        ])
    );
}

/// Store a secret at the statement's incarnation with a sealed material blob and
/// canonical scope columns, as `secret_put` does, so the approval transaction can
/// open and verify the stored secret.
fn seed_agent_secret(
    store: &EncryptedStore,
    name: &str,
    incarnation: &str,
    kind: &str,
    scope: &SecretScope,
) {
    let (host, prefix, location, origin) = phone::columns(scope);
    let scope_json = scope.scope_json().unwrap();
    let material = if kind == "site_login" {
        agent_secret::SecretMaterial::SiteLogin {
            username: crate::secret::Secret::new("alice".into()),
            password: crate::secret::Secret::new("pw".into()),
            otpauth: None,
        }
    } else {
        agent_secret::SecretMaterial::ApiKey(crate::secret::Secret::new(b"material".to_vec()))
    };
    store
        .secret_put_audited(
            &agent_secret::SecretPut {
                name: name.into(),
                kind: kind.into(),
                host: host.map(str::to_owned),
                path_prefix: prefix.map(str::to_owned),
                location: location.map(str::to_owned),
                origin: origin.map(str::to_owned),
                rules: scope_json
                    .as_deref()
                    .filter(|_| kind == "agent_api_key" && scope.is_extended())
                    .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
                    .map(|v| v["rules"].clone()),
                origins: scope_json
                    .as_deref()
                    .filter(|_| kind == "site_login")
                    .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
                    .and_then(|v| v.get("origins").cloned()),
                program: None,
                r#use: None,
                targets: None,
                material_b64url: URL_SAFE_NO_PAD
                    .encode(agent_secret::deposit_plaintext(&material).expose()),
            },
            "fixture",
        )
        .unwrap();
    let blob = agent_secret::seal(&store.key, incarnation, name, scope, &material).unwrap();
    store
        .fenced_write(|tx| {
            tx.execute(
                "UPDATE agent_secrets SET incarnation=?1, envelope=?2, scope_json=?3 WHERE name=?4",
                rusqlite::params![incarnation, blob, scope_json, name],
            )
        })
        .unwrap();
}

fn sample_statement(name: &str) -> (Vec<u8>, Value) {
    let doc = pinned_json("statements.json");
    let case = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("missing statement case {name}"));
    let bytes = unb64(case["statement_b64url"].as_str().unwrap());
    let value = serde_json::from_slice(&bytes).unwrap();
    (bytes, value)
}

fn sample_envelope_bytes(name: &str) -> Vec<u8> {
    let doc = pinned_json("envelopes.json");
    let case = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("missing envelope case {name}"));
    unb64(case["envelope_b64url"].as_str().unwrap())
}

#[test]
fn pairing_bound_sample_envelope_signed_with_test_key_is_granted() {
    let (statement_bytes, statement) = sample_statement("use-v1-api-key");
    let envelope_bytes = sample_envelope_bytes("use-v1-once");
    let now = 1_700_000_000_000_i64;

    let (_root, store) = rig("cingulate-paired-signed", 83);
    store
        .set_federation_self_member_audited(
            statement["member_id"].as_str().unwrap(),
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    let scope = scope_from_statement_use("agent_api_key", &statement["use"]).unwrap();
    let incarnation = statement["secret"]["incarnation"].as_str().unwrap();
    seed_agent_secret(&store, "key", incarnation, "agent_api_key", &scope);

    let signer = SigningKey::from_slice(&[7u8; 32]).unwrap();
    let public_key = signer
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    let fp = "11111111111111111111111111111111";
    let registered = store
        .secret_phone_operation(
            fp,
            Some("pair-cingulate"),
            now,
            &super::PhoneOperation::Register {
                deposit_pub: vec![2u8; 32],
                approval_pub: public_key,
            },
            || true,
            || now,
        )
        .unwrap();
    assert_eq!(registered["status"], "stored");

    let request_id = statement["request_id"].as_str().unwrap();
    let digest = sha256_hex_of_bytes(&statement_bytes);
    store
        .fenced_write(|tx| {
            tx.execute(
                "INSERT INTO secret_pending_requests (request_id,request_kind,secret_name,incarnation,member_id,mapped_owner,mapped_kind,mapped_ref,mapped_epoch,coverage,agent_id,statement_bytes,statement_sha256,request_expires_at_ms,asking_member_id,local_use) VALUES (?1,'approve',?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,'',NULL)",
                rusqlite::params![
                    request_id,
                    statement["secret"]["name"].as_str().unwrap(),
                    incarnation,
                    statement["member_id"].as_str().unwrap(),
                    statement["scope"]["owner"].as_str().unwrap(),
                    statement["scope"]["kind"].as_str().unwrap(),
                    statement["scope"]["ref"].as_str().unwrap(),
                    statement["scope"]["epoch"].as_i64().unwrap(),
                    statement["coverage"].as_str().unwrap(),
                    statement["agent_id"].as_str().unwrap(),
                    statement_bytes,
                    digest,
                    statement["request_expires_at_ms"].as_i64().unwrap(),
                ],
            )?;
            Ok(())
        })
        .unwrap();

    let signature: Signature = signer.sign(&envelope_bytes);
    let reply = store
        .secret_phone_operation(
            fp,
            Some("pair-cingulate"),
            now,
            &super::PhoneOperation::Approve {
                envelope: envelope_bytes,
                signature: signature.to_der().as_bytes().to_vec(),
                card_ref: Some("card-pairing".into()),
            },
            || true,
            || now,
        )
        .unwrap();
    assert_eq!(
        reply,
        json!({"results":[{"request_id":request_id,"outcome":"granted"}]})
    );

    store
        .store
        .with_conn(|conn| {
            let (duration, expires_at_ms, consumed): (String, i64, i64) = conn.query_row(
                "SELECT g.duration, g.expires_at_ms, p.consumed FROM secret_grants g \
                 JOIN secret_pending_requests p ON p.request_id = ?1 WHERE g.secret_name = 'key'",
                [request_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
            assert_eq!(duration, "once");
            assert_eq!(expires_at_ms, now + 600_000);
            assert_eq!(consumed, 1);
            Ok(())
        })
        .unwrap();
}

#[test]
fn fleet_sample_envelope_signed_with_consent_key_is_granted() {
    let (statement_bytes, statement) = sample_statement("use-v4-api-key");
    let envelope_bytes = sample_envelope_bytes("use-v4-once");
    let envelope: Value = serde_json::from_slice(&envelope_bytes).unwrap();
    let now = 1_700_000_000_000_i64;

    let (_root, store) = rig("cingulate-fleet-signed", 84);
    store
        .set_federation_self_member_audited(
            statement["member_id"].as_str().unwrap(),
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    let scope = scope_from_statement_use("agent_api_key", &statement["use"]).unwrap();
    let incarnation = statement["secret"]["incarnation"].as_str().unwrap();
    seed_agent_secret(&store, "key", incarnation, "agent_api_key", &scope);

    let signer = SigningKey::from_slice(&[9u8; 32]).unwrap();
    let public_key = signer
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    let consent_fp = envelope["device_fingerprint"].as_str().unwrap();
    let route_fp = "33333333333333333333333333333333";
    let request_id = statement["request_id"].as_str().unwrap();
    let digest = sha256_hex_of_bytes(&statement_bytes);
    let destination = scope.use_fields().to_string();
    store
        .fenced_write(|tx| {
            tx.execute_batch("UPDATE secret_permission_state SET mode='fleet'")?;
            tx.execute(
                "INSERT INTO fleet_counted_device_keys (fingerprint,public_key,fleet_since_ms,is_local,state) VALUES (?1,?2,100,0,'counting')",
                rusqlite::params![consent_fp, public_key],
            )?;
            tx.execute(
                "INSERT INTO secret_filed_requests (request_id,statement_bytes,statement_sha256,request_expires_at_ms,mode,filing_destination) VALUES (?1,?2,?3,?4,'fleet',?5)",
                rusqlite::params![
                    request_id,
                    statement_bytes,
                    digest,
                    statement["request_expires_at_ms"].as_i64().unwrap(),
                    destination
                ],
            )?;
            tx.execute(
                "INSERT INTO secret_agent_cards (request_id,fleet_id,computer_id,head_agent_id,secret_name,incarnation,asking_owner,asking_kind,asking_ref,asking_epoch,coverage,request_body,expires_at_ms,local_program,card_id,attempts) VALUES (?1,'fleet-A',?2,?3,'key',?4,?5,?6,?7,?8,'scope',x'7b7d',?9,0,?10,1)",
                rusqlite::params![
                    request_id,
                    "22222222222222222222222222222222",
                    statement["agent_id"].as_str().unwrap(),
                    incarnation,
                    statement["scope"]["owner"].as_str().unwrap(),
                    statement["scope"]["kind"].as_str().unwrap(),
                    statement["scope"]["ref"].as_str().unwrap(),
                    statement["scope"]["epoch"].as_i64().unwrap(),
                    statement["request_expires_at_ms"].as_i64().unwrap(),
                    format!("card-{request_id}"),
                ],
            )?;
            tx.execute(
                "INSERT INTO secret_filed_request_generations (request_id,fingerprint,registration_generation) SELECT ?1,fingerprint,registration_generation FROM fleet_counted_device_keys WHERE state='counting'",
                [request_id],
            )?;
            Ok(())
        })
        .unwrap();

    let signature: Signature = signer.sign(&envelope_bytes);
    let reply = store
        .secret_phone_operation(
            route_fp,
            Some("pair-cingulate"),
            now,
            &super::PhoneOperation::Approve {
                envelope: envelope_bytes,
                signature: signature.to_der().as_bytes().to_vec(),
                card_ref: Some("card-fleet".into()),
            },
            || true,
            || now,
        )
        .unwrap();
    assert_eq!(
        reply,
        json!({"results":[{"request_id":request_id,"outcome":"granted"}]})
    );

    store
        .store
        .with_conn(|conn| {
            let duration: String = conn.query_row(
                "SELECT duration FROM secret_grants WHERE secret_name = 'key'",
                [],
                |row| row.get(0),
            )?;
            let active: i64 = conn.query_row(
                "SELECT active FROM secret_agent_cards WHERE request_id = ?1",
                [request_id],
                |row| row.get(0),
            )?;
            assert_eq!(duration, "once");
            assert_eq!(active, 0, "settled fleet card is closed");
            Ok(())
        })
        .unwrap();
}

#[test]
fn refusal_statements_are_refused_by_vault_except_named_library_rules() {
    let doc = pinned_json("refusals.json");
    assert_eq!(doc["tag"], "vault-statements-v1");
    let cases = doc["statements"].as_array().unwrap();
    let (_root, store) = rig("cingulate-refusal-stmts", 85);

    let mut seen_names = BTreeSet::new();
    let mut refused_by_vault = 0usize;
    let mut library_only = 0usize;

    for case in cases {
        let name = case["name"].as_str().unwrap();
        assert!(
            seen_names.insert(name.to_owned()),
            "duplicate refusal case {name}"
        );
        let bytes = unb64(case["statement_b64url"].as_str().unwrap());
        let outcome = vault_statement_reader(&store, &bytes);
        if let Some((_, corpus_error, reason)) = LIBRARY_ONLY_STATEMENT_REFUSALS
            .iter()
            .find(|(n, _, _)| *n == name)
        {
            assert_eq!(
                case["error"].as_str().unwrap(),
                *corpus_error,
                "{name}: library error code"
            );
            assert!(
                outcome.is_ok(),
                "{name}: listed as library-only ({reason}), but the vault refused it: {outcome:?}"
            );
            library_only += 1;
        } else {
            assert!(
                outcome.is_err(),
                "{name}: library refused it ({}), but the vault's statement reader accepted it ({outcome:?}); \
                 if its only refusal reason is a rule of the library, list it with that reason",
                case["error"]
            );
            refused_by_vault += 1;
        }
    }

    assert_eq!(cases.len(), 39, "total refusal statement cases");
    assert_eq!(refused_by_vault, 36, "refused by both library and vault");
    assert_eq!(library_only, 3, "library-only statement refusals present");
    assert_eq!(library_only, LIBRARY_ONLY_STATEMENT_REFUSALS.len());
    assert_eq!(refused_by_vault + library_only, cases.len());
}

/// Two of the three library-only exceptions above can also be driven through the
/// vault's live approval transaction (`secret_approval_tx`), not just its
/// statement reader: one is granted as a use approval and one is executed as a
/// secret deletion. (The third, `vault-access-for-two-hours`, carries a fixed
/// sample `op_sha256` value that is not the hash of any real operation bytes, and
/// `access_approval_check` rebuilds the statement with the hash of stored
/// operation bytes, so no stored operation can match it.) Showing the vault's
/// approval transaction itself grant or delete on these two proves their
/// refusal by the library comes from a library rule, not a vault check.
#[test]
fn library_only_statement_exceptions_pass_the_real_approval_transaction() {
    let refusals = pinned_json("refusals.json");
    for (name, delete) in [
        ("the-vault-asks-itself", false),
        ("a-deletion-is-not-read-by-this-version", true),
    ] {
        let case = refusals["statements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("missing refusal case {name}"));
        let statement_bytes = unb64(case["statement_b64url"].as_str().unwrap());
        let statement: Value = serde_json::from_slice(&statement_bytes).unwrap();
        let now = 1_700_000_000_000_i64;
        let (_root, store) = rig("cingulate-library-only-live", if delete { 86 } else { 87 });
        store
            .set_federation_self_member_audited(
                statement["member_id"].as_str().unwrap(),
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        let seed_use = if delete {
            sample_statement("use-v1-api-key").1["use"].clone()
        } else {
            statement["use"].clone()
        };
        let scope = scope_from_statement_use("agent_api_key", &seed_use).unwrap_or_else(|e| {
            panic!("{name} (delete={delete}): seed_use {seed_use} failed: {e}")
        });
        let secret_name = statement["secret"]["name"].as_str().unwrap();
        let incarnation = statement["secret"]["incarnation"].as_str().unwrap();
        seed_agent_secret(&store, secret_name, incarnation, "agent_api_key", &scope);

        let request_id = statement["request_id"].as_str().unwrap();
        let digest = sha256_hex_of_bytes(&statement_bytes);
        let scope_obj = statement.get("scope").cloned().unwrap_or(Value::Null);
        store
            .fenced_write(|tx| {
                tx.execute(
                    "INSERT INTO secret_pending_requests (request_id,request_kind,secret_name,incarnation,member_id,mapped_owner,mapped_kind,mapped_ref,mapped_epoch,coverage,agent_id,statement_bytes,statement_sha256,request_expires_at_ms,asking_member_id,local_use) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,NULL)",
                    rusqlite::params![
                        request_id,
                        if delete { "delete" } else { "approve" },
                        secret_name,
                        incarnation,
                        statement["member_id"].as_str().unwrap(),
                        scope_obj["owner"].as_str(),
                        scope_obj["kind"].as_str(),
                        scope_obj["ref"].as_str(),
                        scope_obj["epoch"].as_i64(),
                        statement.get("coverage").and_then(Value::as_str),
                        statement.get("agent_id").and_then(Value::as_str),
                        statement_bytes,
                        digest,
                        statement["request_expires_at_ms"].as_i64().unwrap(),
                        statement
                            .get("asking_member_id")
                            .and_then(Value::as_str)
                            .unwrap_or(""),
                    ],
                )?;
                Ok(())
            })
            .unwrap();

        let expiry = statement["request_expires_at_ms"].as_i64().unwrap();
        let envelope = canonical_bytes(&json!({
            "v": "ck-secret-use-envelope/v1",
            "items": [{"request_id": request_id, "statement_sha256": digest}],
            "decision": if delete { "delete" } else { "allow" },
            "duration": if delete { "none" } else { "once" },
            "grant_expires_at_ms": if delete { expiry as u64 } else { (now + 600_000) as u64 },
            "device_fingerprint": "11111111111111111111111111111111",
            "issued_at_ms": now as u64,
        }));
        let fp = "11111111111111111111111111111111";
        let reply = store
            .fenced_write(|tx| {
                store.secret_approval_tx(
                    tx,
                    fp,
                    ApprovalAuthority::DesktopConfirmed {
                        computer: "replay-desktop",
                    },
                    &envelope,
                    Some("card-lib-only"),
                    delete,
                    now,
                )
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            reply,
            json!({"results":[{"request_id":request_id,"outcome":"granted"}]}),
            "{name}: live vault approval result"
        );

        store
            .store
            .with_conn(|conn| {
                let exists: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM agent_secrets WHERE name = ?1)",
                    [secret_name],
                    |row| row.get(0),
                )?;
                if delete {
                    assert!(!exists, "{name}: secret must be deleted");
                } else {
                    assert!(exists, "{name}: granted secret stays stored");
                    let grants: i64 = conn.query_row(
                        "SELECT COUNT(*) FROM secret_grants WHERE secret_name = ?1",
                        [secret_name],
                        |row| row.get(0),
                    )?;
                    assert_eq!(grants, 1, "{name}: one grant written");
                }
                Ok(())
            })
            .unwrap();
    }
}
