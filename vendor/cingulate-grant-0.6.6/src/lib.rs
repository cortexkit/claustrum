//! Canonical payloads of permissions and refusals, and deterministic card rendering.
//!
//! A [`GrantPayload`] says what a person allows, a [`DenyPayload`] what a person
//! doesn't allow. Verify the carrying record before calling [`GrantPayload::decode`]
//! or [`DenyPayload::decode`]. This crate checks the payload against the record, not
//! the record's signature or the guard's current action definitions, resource labels,
//! or migration policy. It does check the labels of the resource kinds `email` and
//! `website`: [`resource_label`] gives the only one it accepts.
//!
//! The [`paths`] module reads the absolute path forms of macOS, Linux and
//! Windows without changing their spelling.
//!
//! Before a guard uses a permission, it asks [`covers`] whether a refusal stands
//! against the request.
//!
//! # Refusal codes
//!
//! - `payload_too_large` (`$`): more than 65,536 bytes.
//! - `invalid_json` (`$`): JSON or UTF-8 could not be decoded.
//! - `payload_not_canonical` (`$`): canonical serialization differs from the input,
//!   including for duplicate JSON members.
//! - `payload_digest_mismatch` (`payload_digest`): the record does not carry the
//!   lowercase SHA-256 digest of the bytes.
//! - `grant_id_mismatch` (`grant_id`): the payload and record grant IDs differ.
//! - `deny_id_mismatch` (`deny_id`): the payload and record refusal IDs differ.
//! - `issuer_mismatch` (`issuer`): the payload and record of a refusal name
//!   different issuers.
//! - `computers_mismatch` (`computers`): the payload and record computer lists differ.
//! - `invalid_field`: an unknown, missing, or invalid member or array element.
//!   Paths use dots for member names and zero-based brackets for array indices.
//! - `repeated` ([`picked`] only): an entry equals an earlier one, or an option
//!   stands in two records.
//! - `limit_exceeded` ([`picked`] only): with all its options ticked, a record
//!   would have more than 64 rows, replace more than 16 permissions, or have a
//!   payload of more than 65,536 bytes.

mod decode;
mod deny;
mod everyday;
mod lines;
pub mod paths;
mod picked;
mod place;
mod render;

use std::{collections::BTreeSet, fmt};

pub use decode::valid_row_key;
pub use deny::{
    covers, render_deny, resource_covers, AccessRequest, Covers, DenyAction, DenyCard,
    DenyCardComputers, DenyCardRow, DenyComputers, DenyHolder, DenyInput, DenyPayload,
    DenyRecordFacts, DenyRow, DenyRowInput, DenySubject, RequestedResource, RequestedSubject,
    DENY_PAYLOAD_KIND,
};
pub use everyday::everyday;
pub use lines::permission_lines;
pub use picked::{allowed_on_ordinary_cards, picked, PickedGrant, PickedRecord};
pub use place::{may_be_one_mailbox, resource_label};
pub use render::{
    render, render_computers, rule_text, short_id, CardComputer, CardComputerName, CardExpert,
    CardFlow, CardGroup, CardResource, CardRow, ExpertAction, ExpertGroup, ExpertRow, GrantCard,
    Name, NamedId, Names,
};
pub use secret_use::{SecretDestination, SecretKind};
use serde::Serialize;
use sha2::{Digest, Sha256};

// Compiles and runs the example in the README.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;

const MAX_BYTES: usize = 64 * 1024;
const MAX_SAFE_INTEGER: i64 = (1 << 53) - 1;

/// Facts from the verified carrying record, not from the payload.
#[derive(Clone, Copy, Debug)]
pub struct RecordFacts<'a> {
    pub id: &'a str,
    pub computers: &'a [String],
    pub payload_digest: &'a str,
    pub issued_at_ms: i64,
}

/// A stable code and the path at which validation stopped. `$` is the root.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Refusal {
    pub code: &'static str,
    pub field: String,
}

impl Refusal {
    fn new(code: &'static str, field: impl Into<String>) -> Self {
        Self {
            code,
            field: field.into(),
        }
    }

    fn invalid(field: impl Into<String>) -> Self {
        Self::new("invalid_field", field)
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at {}", self.code, self.field)
    }
}

impl std::error::Error for Refusal {}

macro_rules! wire_enum {
    ($name:ident { $($variant:ident => $wire:literal),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
        pub enum $name {
            $(#[serde(rename = $wire)] $variant),+
        }

        impl $name {
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $wire),+ }
            }

            pub(crate) fn parse(value: &str) -> Option<Self> {
                match value { $($wire => Some(Self::$variant),)+ _ => None }
            }
        }
    };
}

wire_enum!(Decision {
    Install => "install",
    Use => "use",
    InstallAndUse => "install_and_use",
    KeepExisting => "keep_existing",
});

wire_enum!(SubjectKind {
    Bot => "bot",
    Connection => "connection",
    Package => "package",
    Ability => "ability",
    Credential => "credential",
    Secret => "secret",
});

wire_enum!(ResourceKind {
    Repository => "repository",
    Account => "account",
    MailDomain => "mail_domain",
    Host => "host",
    Folder => "folder",
    Target => "target",
    Email => "email",
    Website => "website",
});

wire_enum!(Effect { Read => "read", Change => "change", Send => "send" });

wire_enum!(PayloadKind { V1 => "grant-payload/v1", V2 => "grant-payload/v2" });

pub mod secret_use;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Holder {
    Agent {
        agent_id: String,
        /// Required for secrets: false covers only the head; true includes its workers.
        #[serde(skip_serializing_if = "Option::is_none")]
        workers: Option<bool>,
    },
    Project {
        project_root: String,
    },
    Package {
        name: String,
    },
    Computer,
    Flow {
        machine_id: String,
        flow_id: String,
        install_id: String,
        version: i64,
        code_hash: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Subject {
    pub kind: SubjectKind,
    pub id: String,
    /// Where the subject may be sent. Required on a `secret` subject and on a
    /// flow-held `credential` subject (an `agent_api_key` destination only);
    /// absent everywhere else. It is signed but not part of the row key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<SecretDestination>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Resource {
    pub kind: ResourceKind,
    pub key: String,
    pub label: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Action {
    pub id: String,
    pub definition_digest: String,
    pub label: String,
    pub effect: Effect,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Group {
    pub id: String,
    pub digest: String,
    pub label: String,
    pub effect: Effect,
}

/// One row to mint. The row key is derived rather than supplied by the guard.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RowInput {
    pub holder: Holder,
    pub subject: Subject,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<Resource>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<Action>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<Group>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<String>>,
}

impl RowInput {
    fn requires_secrets_feature(&self) -> bool {
        matches!(self.holder, Holder::Flow { .. }) || self.subject.kind == SubjectKind::Secret
    }

    fn signs_in(&self) -> bool {
        self.subject.kind == SubjectKind::Secret
            && self
                .actions
                .iter()
                .any(|action| action.id == secret_use::SIGN_IN)
    }
}

/// Inputs to [`GrantPayload::encode`], before sorting and validation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct GrantInput {
    pub grant_id: String,
    pub issuer: String,
    pub decision: Decision,
    pub rows: Vec<RowInput>,
    pub computers: Vec<String>,
    pub expires_at_ms: Option<i64>,
    pub replaces: Vec<String>,
}

/// A validated row of a grant payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Row {
    input: RowInput,
    row_key: String,
}

impl Row {
    pub fn holder(&self) -> &Holder {
        &self.input.holder
    }
    pub fn subject(&self) -> &Subject {
        &self.input.subject
    }
    pub fn resource(&self) -> Option<&Resource> {
        self.input.resource.as_ref()
    }
    pub fn actions(&self) -> &[Action] {
        &self.input.actions
    }
    pub fn groups(&self) -> &[Group] {
        &self.input.groups
    }
    pub fn methods(&self) -> Option<&[String]> {
        self.input.methods.as_deref()
    }
    pub fn row_key(&self) -> &str {
        &self.row_key
    }
}

/// Verified payload bytes and the fields decoded from them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GrantPayload {
    canonical_bytes: Vec<u8>,
    kind: PayloadKind,
    grant_id: String,
    issuer: String,
    decision: Decision,
    rows: Vec<Row>,
    computers: Vec<String>,
    expires_at_ms: Option<i64>,
    replaces: Vec<String>,
}

/// A payload projection for effective-grant evaluation, not policy validation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GrantFacts {
    pub grant_id: String,
    pub issued_at_ms: i64,
    pub expires_at_ms: Option<i64>,
    pub replaces: Vec<String>,
    pub rows: Vec<RowFacts>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RowFacts {
    pub row_key: String,
    pub subject: String,
    /// Worker coverage for an agent-held secret; absent on all other rows.
    pub workers: Option<bool>,
    pub actions: BTreeSet<String>,
    /// Unexpanded `(id, digest)` references, distinct from explicit actions.
    pub groups: BTreeSet<(String, String)>,
}

impl GrantPayload {
    /// Mint a canonical payload. Arrays are sorted without dropping duplicates;
    /// the decoder then applies the same checks as for an incoming payload.
    pub fn encode(mut input: GrantInput, issued_at_ms: i64) -> Result<Self, Refusal> {
        for row in &mut input.rows {
            row.actions.sort_by(|a, b| a.id.cmp(&b.id));
            row.groups.sort_by(|a, b| a.id.cmp(&b.id));
            if let Some(methods) = &mut row.methods {
                methods.sort();
            }
        }
        input.rows.sort_by_cached_key(derive_row_key);
        check_worker_expiry(
            input.rows.iter().map(|row| &row.holder),
            input.expires_at_ms.is_some(),
        )?;
        // JCS serializes numbers as binary64. Refuse an out-of-range timestamp
        // before serialization can round it to a different integer.
        if input
            .expires_at_ms
            .is_some_and(|ms| !(0..=MAX_SAFE_INTEGER).contains(&ms))
        {
            return Err(Refusal::invalid("expires_at_ms"));
        }
        for (index, row) in input.rows.iter().enumerate() {
            if matches!(row.holder, Holder::Flow { version, .. } if !valid_flow_version(version)) {
                return Err(Refusal::invalid(format!("rows[{index}].holder.version")));
            }
        }
        input.computers.sort();
        input.replaces.sort();

        #[derive(Serialize)]
        struct Wire<'a> {
            kind: PayloadKind,
            #[serde(flatten)]
            input: &'a GrantInput,
        }
        let bytes = serde_jcs::to_vec(&Wire {
            kind: if input
                .rows
                .iter()
                .any(|row| !row.groups.is_empty() || row.requires_secrets_feature())
            {
                PayloadKind::V2
            } else {
                PayloadKind::V1
            },
            input: &input,
        })
        .map_err(|_| Refusal::invalid("$"))?;
        Self::decode(
            &bytes,
            RecordFacts {
                id: &input.grant_id,
                computers: &input.computers,
                payload_digest: &digest(&bytes),
                issued_at_ms,
            },
        )
    }

    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical_bytes
    }
    pub fn kind(&self) -> PayloadKind {
        self.kind
    }
    pub fn payload_digest(&self) -> String {
        digest(self.canonical_bytes())
    }
    pub fn grant_id(&self) -> &str {
        &self.grant_id
    }
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    pub fn decision(&self) -> Decision {
        self.decision
    }
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }
    pub fn computers(&self) -> &[String] {
        &self.computers
    }
    pub fn expires_at_ms(&self) -> Option<i64> {
        self.expires_at_ms
    }
    pub fn replaces(&self) -> &[String] {
        &self.replaces
    }

    /// Whether this payload uses an automation holder or agent secret subject.
    pub fn requires_secrets_feature(&self) -> bool {
        self.rows
            .iter()
            .any(|row| row.input.requires_secrets_feature())
    }

    /// Whether a row lets its holder sign in with a saved login and press the button
    /// too. Versions before 0.6.6 refuse such a payload, so an app has to name the
    /// feature `secret-sign-in` before it gets the card.
    pub fn requires_sign_in_feature(&self) -> bool {
        self.rows.iter().any(|row| row.input.signs_in())
    }

    /// Old version 2 cards always required the groups feature. Newer version 2
    /// cards can use the automation/secret additions without groups.
    pub fn requires_groups_feature(&self) -> bool {
        self.kind == PayloadKind::V2
            && (!self.requires_secrets_feature()
                || self.rows.iter().any(|row| !row.groups().is_empty()))
    }

    /// Project the grant using the carrying record's verified issuance timestamp.
    /// A group-only row has no explicit actions. Before enforcing a grant, the
    /// guard must validate and expand each group against its own vocabulary.
    pub fn to_grant_facts(&self, issued_at_ms: i64) -> GrantFacts {
        GrantFacts {
            grant_id: self.grant_id.clone(),
            issued_at_ms,
            expires_at_ms: self.expires_at_ms,
            replaces: self.replaces.clone(),
            rows: self
                .rows
                .iter()
                .map(|row| RowFacts {
                    row_key: row.row_key.clone(),
                    subject: format!("{}:{}", row.subject().kind.as_str(), row.subject().id),
                    workers: match row.holder() {
                        Holder::Agent { workers, .. } => *workers,
                        _ => None,
                    },
                    actions: row
                        .actions()
                        .iter()
                        .map(|action| action.id.clone())
                        .collect(),
                    groups: row
                        .groups()
                        .iter()
                        .map(|group| (group.id.clone(), group.digest.clone()))
                        .collect(),
                })
                .collect(),
        }
    }
}

/// Returns the payload's canonical form: the RFC 8785 JSON Canonicalization
/// Scheme bytes for `bytes`.
///
/// Parses `bytes` as JSON and re-serializes the value with `serde_jcs`, so the
/// decoder and external checks share one canonicalization path. Requires
/// `serde_json` with the `float_roundtrip` feature for conformant number output.
pub fn canonicalize(bytes: &[u8]) -> Result<Vec<u8>, Refusal> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| Refusal::new("invalid_json", "$"))?;
    serde_jcs::to_vec(&value).map_err(|_| Refusal::new("payload_not_canonical", "$"))
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn valid_flow_version(version: i64) -> bool {
    (1..=MAX_SAFE_INTEGER).contains(&version)
}

fn check_worker_expiry<'a>(
    mut holders: impl Iterator<Item = &'a Holder>,
    has_expiry: bool,
) -> Result<(), Refusal> {
    if has_expiry {
        if let Some(index) = holders.position(|holder| {
            matches!(
                holder,
                Holder::Agent {
                    workers: Some(true),
                    ..
                }
            )
        }) {
            return Err(Refusal::invalid(format!("rows[{index}].holder.workers")));
        }
    }
    Ok(())
}

fn escape(value: &str, flow: bool) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '%' => escaped.push_str("%25"),
            '|' => escaped.push_str("%7C"),
            '*' => escaped.push_str("%2A"),
            ':' if flow => escaped.push_str("%3A"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn derive_row_key(row: &RowInput) -> String {
    let holder = match &row.holder {
        Holder::Agent { agent_id, workers } => {
            let kind = if row.subject.kind == SubjectKind::Secret && *workers == Some(true) {
                "agent+workers"
            } else {
                "agent"
            };
            format!("{kind}:{}", escape(agent_id, false))
        }
        Holder::Project { project_root } => format!("project:{}", escape(project_root, false)),
        Holder::Package { name } => format!("package:{}", escape(name, false)),
        Holder::Computer => "computer".into(),
        Holder::Flow {
            machine_id,
            flow_id,
            install_id,
            version,
            code_hash,
        } => format!(
            "flow:{machine_id}:{}:{}:{version}:{code_hash}",
            escape(flow_id, true),
            escape(install_id, true)
        ),
    };
    join_row_key(
        &holder,
        row.subject.kind,
        &row.subject.id,
        row.resource.as_ref(),
    )
}

/// `holder` is the escaped first part of the key.
fn join_row_key(
    holder: &str,
    subject: SubjectKind,
    id: &str,
    resource: Option<&Resource>,
) -> String {
    let resource = resource.map_or_else(
        || "*".into(),
        |r| format!("{}:{}", r.kind.as_str(), escape(&r.key, false)),
    );
    format!(
        "{holder}|{}:{}|{resource}",
        subject.as_str(),
        escape(id, false)
    )
}
