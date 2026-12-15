//! Canonical grant payload encoding and deterministic card rendering.
//!
//! Verify the carrying record before calling [`GrantPayload::decode`]. This crate
//! checks the payload against the record, not the record's signature or the guard's
//! current action definitions, resource labels, or migration policy.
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
//! - `computers_mismatch` (`computers`): the payload and record computer lists differ.
//! - `invalid_field`: an unknown, missing, or invalid member or array element.
//!   Paths use dots for member names and zero-based brackets for array indices.

mod decode;
mod render;

use std::{collections::BTreeSet, fmt};

pub use decode::valid_row_key;
pub use render::{
    render, render_computers, CardComputer, CardExpert, CardGroup, CardResource, CardRow,
    ExpertAction, ExpertGroup, ExpertRow, GrantCard, Name, NamedId, Names,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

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

            fn parse(value: &str) -> Option<Self> {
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
});

wire_enum!(ResourceKind {
    Repository => "repository",
    Account => "account",
    MailDomain => "mail_domain",
    Host => "host",
    Folder => "folder",
    Target => "target",
});

wire_enum!(Effect { Read => "read", Change => "change", Send => "send" });

wire_enum!(PayloadKind { V1 => "grant-payload/v1", V2 => "grant-payload/v2" });

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Holder {
    Agent { agent_id: String },
    Project { project_root: String },
    Package { name: String },
    Computer,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Subject {
    pub kind: SubjectKind,
    pub id: String,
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
    pub actions: BTreeSet<String>,
    /// Unexpanded `(id, digest)` references, distinct from explicit actions.
    pub groups: BTreeSet<(String, String)>,
}

impl GrantPayload {
    /// Mint a canonical payload. Arrays are sorted without dropping duplicates;
    /// the decoder then applies the same checks as for an incoming payload.
    pub fn encode(mut input: GrantInput, issued_at_ms: i64) -> Result<Self, Refusal> {
        // JCS serializes numbers as binary64. Refuse an out-of-range timestamp
        // before serialization can round it to a different integer.
        if input
            .expires_at_ms
            .is_some_and(|ms| !(0..=MAX_SAFE_INTEGER).contains(&ms))
        {
            return Err(Refusal::invalid("expires_at_ms"));
        }
        for row in &mut input.rows {
            row.actions.sort_by(|a, b| a.id.cmp(&b.id));
            row.groups.sort_by(|a, b| a.id.cmp(&b.id));
        }
        input.rows.sort_by_cached_key(derive_row_key);
        input.computers.sort();
        input.replaces.sort();

        #[derive(Serialize)]
        struct Wire<'a> {
            kind: PayloadKind,
            #[serde(flatten)]
            input: &'a GrantInput,
        }
        let bytes = serde_jcs::to_vec(&Wire {
            kind: if input.rows.iter().any(|row| !row.groups.is_empty()) {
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

fn derive_row_key(row: &RowInput) -> String {
    fn escape(value: &str) -> String {
        let mut escaped = String::with_capacity(value.len());
        for ch in value.chars() {
            match ch {
                '%' => escaped.push_str("%25"),
                '|' => escaped.push_str("%7C"),
                '*' => escaped.push_str("%2A"),
                _ => escaped.push(ch),
            }
        }
        escaped
    }

    let holder = match &row.holder {
        Holder::Agent { agent_id } => format!("agent:{}", escape(agent_id)),
        Holder::Project { project_root } => format!("project:{}", escape(project_root)),
        Holder::Package { name } => format!("package:{}", escape(name)),
        Holder::Computer => "computer".into(),
    };
    let resource = row.resource.as_ref().map_or_else(
        || "*".into(),
        |r| format!("{}:{}", r.kind.as_str(), escape(&r.key)),
    );
    format!(
        "{holder}|{}:{}|{resource}",
        row.subject.kind.as_str(),
        escape(&row.subject.id)
    )
}
