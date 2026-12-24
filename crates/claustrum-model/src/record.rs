//! The typed vault record.
//!
//! A [`VaultRecord`] is the vault's INTERNAL, typed view of one credential: enough
//! structure for the vault to reason about freshness and refresh. The consumer
//! never sees this type — a `get` returns only the opaque `payload` bytes. The
//! whole record is encrypted at rest as a single unit, so none of the internal
//! fields (the OAuth tokens, the source, the adapter name) leak to a read.
//!
//! ## Plaintext vs encrypted
//!
//! Two fields are kept ALSO as plaintext columns beside the ciphertext, because
//! the store must read them without decrypting:
//! - `record_version` — the monotonic version, bumped on every write/refresh. It
//!   is bound into the cipher envelope's authenticated data (anti-rollback), so the
//!   plaintext column and the ciphertext are always written together in one fenced
//!   transaction; a read uses it to build the decrypt binding and to power the
//!   consumer's `record_version`-keyed cache.
//! - the key fingerprint — so a master-key rotation scan can find records under the
//!   old key without decrypting every row.
//!
//! Everything else here is part of the encrypted plaintext.

use serde::{Deserialize, Serialize};

use crate::{oauth::OAuthCredential, secret::SecretBytes};

/// The current schema version of the encrypted record body. Bumped only when the
/// record's PLAINTEXT structure changes in a way a decoder must branch on; it is
/// independent of the cipher envelope's `cipher_version`.
pub const RECORD_SCHEMA_VERSION: u32 = 1;

/// What kind of credential a record holds. Drives whether refresh applies and how
/// the payload is interpreted by its consumer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    /// An OAuth credential with refreshable tokens (`oauth` is populated).
    Oauth,
    /// A static API key (no refresh).
    ApiKey,
    /// Provider fields the vault uses to mint short-lived tokens instead of serving
    /// the stored fields themselves.
    TokenKey,
    /// A database connection string.
    Dsn,
    /// A manually captured session-cookie header. The payload remains opaque, has no
    /// declared expiry, and is never refreshable.
    Cookie,
    /// Opaque bytes with no vault-understood structure (no refresh).
    Opaque,
    /// A private signing key the vault EXERCISES on behalf of a caller rather than
    /// serving: see `credential.sign`.
    ///
    /// This kind is the FENCE, not a label. `credential.sign` refuses every other
    /// kind with `kind_not_signable`, so without it a capability handle for an API
    /// key could produce signatures under that key and the vault would be a general
    /// signing oracle over every stored secret.
    ///
    /// Enforced in the type deliberately, and NOT derived from the credential id: a
    /// prefix is not authoritative here (this repo already rejected prefix-parsing
    /// for adapter selection, because the stored adapter can be overridden at write
    /// time, and the same argument applies to anything a writer controls).
    ///
    /// The vault exercises this key and refuses ordinary payload reads even when
    /// a get-capable handle resolves to it.
    SigningKey,
    /// An X25519 recipient private key held for in-vault HPKE opening.
    KemKey,
}

impl CredentialKind {
    /// The kind name used in operator output and serialized records.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oauth => "oauth",
            Self::ApiKey => "api_key",
            Self::TokenKey => "token_key",
            Self::Dsn => "dsn",
            Self::Cookie => "cookie",
            Self::Opaque => "opaque",
            Self::SigningKey => "signing_key",
            Self::KemKey => "kem_key",
        }
    }

    /// The vault exercises these keys itself; ordinary reads never serve their
    /// private payloads, even to a caller holding a get-capable handle.
    pub fn is_vault_held_key(self) -> bool {
        match self {
            Self::SigningKey | Self::KemKey => true,
            Self::Oauth
            | Self::ApiKey
            | Self::TokenKey
            | Self::Dsn
            | Self::Cookie
            | Self::Opaque => false,
        }
    }

    /// Whether a read may return the stored payload rather than exercise the key.
    pub fn payload_gettable(self) -> bool {
        match self {
            Self::SigningKey | Self::KemKey | Self::TokenKey => false,
            Self::Oauth | Self::ApiKey | Self::Dsn | Self::Cookie | Self::Opaque => true,
        }
    }
}

/// The non-secret lifecycle state of a stored record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordState {
    /// Decryptable and serveable.
    Active,
    /// Authoritatively invalidated (revoke / a static-record report): the credential
    /// is present but must not be served until re-auth.
    NeedsReauth,
    /// Intentionally withdrawn by an operator through `logout`. Retired credentials
    /// remain unreadable to consumers, but are not a health alarm.
    Retired,
    /// Undecryptable / corrupt: quarantined so a `get` fails closed for this id
    /// while the rest of the vault keeps serving.
    Corrupt,
}

impl RecordState {
    /// The stable lowercase wire/display form (also what the `state` column stores).
    pub fn as_str(self) -> &'static str {
        match self {
            RecordState::Active => "active",
            RecordState::NeedsReauth => "needs_reauth",
            RecordState::Retired => "retired",
            RecordState::Corrupt => "corrupt",
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> RecordState {
        match s {
            "active" => RecordState::Active,
            "needs_reauth" => RecordState::NeedsReauth,
            "retired" => RecordState::Retired,
            // `corrupt` and ANY unrecognized value fail closed to Corrupt: an
            // unknown lifecycle string must never be served as if active.
            _ => RecordState::Corrupt,
        }
    }
}

/// NON-SECRET provider account identity, captured once at login from the token
/// exchange response (Anthropic returns it inline; OpenAI carries it in id_token
/// claims). Stored because some providers' access tokens are opaque (Anthropic), so
/// identity cannot be parsed live at serve time the way the OpenAI claim table does.
/// Display/routing metadata only — never part of an authorization decision.
///
/// THE TWO IDENTITY FIELDS ARE NOT INTERCHANGEABLE, and which one a capture site
/// fills decides whether consumers can tell accounts apart. `account_id` is what the
/// read surface serves as identity and what consumers join on; `email` is display
/// metadata. A record carrying only `email` therefore RENDERS a value while
/// resolving no identity, which presents downstream as accounts collapsing into one
/// unlabelled entry -- a symptom that looks like the capture never happened.
///
/// So: never populate `email` alone. When a provider discloses only an email (opaque
/// tokens, no claim to parse), put it in BOTH fields -- consumers treat `account_id`
/// as an opaque stable string, and an email satisfies that. [`Self::is_servable`]
/// states the rule as a predicate.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecordIdentity {
    /// The provider's account id (person and organization for Claude logins).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    /// The account UUID before organization scoping, on Claude logins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person_id: Option<String>,
    /// The organization UUID on Claude logins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    /// The account email, when the provider disclosed it at login.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Human-readable organization/workspace name (the subscription the token draws
    /// limits from), when disclosed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_name: Option<String>,
}

impl RecordIdentity {
    /// Validate the bounded non-secret labels before a store write. Keeping this at
    /// the record boundary prevents authenticated admin-op bytes from bypassing CLI
    /// validation and making account grouping depend on malformed metadata.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(account_id) = self.account_id.as_deref() {
            if account_id.trim().is_empty() {
                return Err("account_id must not be empty".to_string());
            }
            validate_identity_value("account_id", account_id)?;
        }
        if let Some(email) = self.email.as_deref() {
            validate_identity_value("email", email)?;
        }
        if let Some(org_name) = self.org_name.as_deref() {
            validate_identity_value("org_name", org_name)?;
        }
        if let Some(person_id) = self.person_id.as_deref() {
            validate_identity_value("person_id", person_id)?;
        }
        if let Some(org_id) = self.org_id.as_deref() {
            if !is_valid_org_id(org_id) {
                return Err("invalid org_id".into());
            }
        }
        Ok(())
    }

    /// Drop email-only identity before validation or persistence; consumers join on
    /// account_id, so keeping its display-only counterpart would advertise a label
    /// that cannot identify an account.
    pub fn normalized(self) -> Self {
        if self.is_servable() {
            self
        } else {
            RecordIdentity {
                account_id: None,
                email: None,
                ..self
            }
        }
    }

    /// Whether this identity can be served without collapsing a consumer's labelling.
    ///
    /// False for the one shape that looks captured and behaves as though it was not:
    /// an `email` with no `account_id`. Written as a predicate rather than left in
    /// prose so a capture site can be tested against it, since the failure is silent
    /// at every layer -- it type-checks, it stores, it serves, and it surfaces only as
    /// a consumer that cannot distinguish two accounts.
    pub fn is_servable(&self) -> bool {
        !(self.email.is_some() && self.account_id.is_none())
    }

    /// Whether every field is absent (nothing worth storing).
    pub fn is_empty(&self) -> bool {
        self.account_id.is_none()
            && self.person_id.is_none()
            && self.org_id.is_none()
            && self.email.is_none()
            && self.org_name.is_none()
    }

    pub fn has_claude_org_identity(&self) -> bool {
        let (Some(person), Some(org), Some(account)) = (
            self.person_id.as_deref(),
            self.org_id.as_deref(),
            self.account_id.as_deref(),
        ) else {
            return false;
        };
        account.split_once(':') == Some((person, org))
            && is_claude_uuid(person)
            && is_claude_uuid(org)
            && !person
                .bytes()
                .chain(org.bytes())
                .any(|byte| byte.is_ascii_uppercase())
    }

    pub fn matches_claude_person(&self, person: &str) -> bool {
        self.account_id.as_deref().is_none_or(|id| {
            let stored_person = id.split_once(':').map_or(id, |(person, _)| person);
            stored_person.eq_ignore_ascii_case(person)
        }) && self
            .person_id
            .as_deref()
            .is_none_or(|stored| stored.eq_ignore_ascii_case(person))
    }
}

/// A provider observation with both Claude UUIDs present and normalized.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(try_from = "ClaudeOrgUuids")]
pub struct ClaudeOrgIdentity {
    person: String,
    org: String,
}

#[derive(Deserialize)]
struct ClaudeOrgUuids {
    person: String,
    org: String,
}

impl TryFrom<ClaudeOrgUuids> for ClaudeOrgIdentity {
    type Error = &'static str;

    fn try_from(value: ClaudeOrgUuids) -> Result<Self, Self::Error> {
        Self::from_uuids(&value.person, &value.org).ok_or("invalid Claude UUIDs")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaudePersonMismatch;

impl ClaudeOrgIdentity {
    pub fn from_uuids(person: &str, org: &str) -> Option<Self> {
        (is_claude_uuid(person) && is_claude_uuid(org)).then(|| Self {
            person: person.to_ascii_lowercase(),
            org: org.to_ascii_lowercase(),
        })
    }

    /// On sign-in the token exchange is authoritative, even on a replacement.
    pub fn stamp(&self, identity: &mut RecordIdentity) {
        identity.account_id = Some(format!("{}:{}", self.person, self.org));
        identity.person_id = Some(self.person.clone());
        identity.org_id = Some(self.org.clone());
    }

    /// A later profile may identify a new organization, never a different person.
    pub fn observe(&self, identity: &mut RecordIdentity) -> Result<bool, ClaudePersonMismatch> {
        if !identity.matches_claude_person(&self.person) {
            return Err(ClaudePersonMismatch);
        }
        if identity.has_claude_org_identity()
            && identity.person_id.as_deref() == Some(&self.person)
            && identity.org_id.as_deref() == Some(&self.org)
        {
            return Ok(false);
        }
        self.stamp(identity);
        Ok(true)
    }
}

fn is_claude_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

/// Compare account IDs while legacy Claude logins still carry a bare person ID.
/// When both records are Claude subscription logins, a bare ID can match the
/// same person in an organization; if both IDs name an organization, it must
/// match too. Remove this compatibility rule once all Claude login IDs include
/// their organization.
pub fn account_ids_match(
    left: Option<&str>,
    right: Option<&str>,
    both_claude_logins: bool,
) -> bool {
    let (Some(left), Some(right), true) = (left, right, both_claude_logins) else {
        return left == right;
    };
    let mut left = left.splitn(2, ':');
    let mut right = right.splitn(2, ':');
    let same_person = left.next() == right.next();
    let (left_org, right_org) = (left.next(), right.next());
    same_person && (left_org.is_none() || right_org.is_none() || left_org == right_org)
}

fn validate_identity_value(field: &str, value: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("{field} must not be empty"));
    }
    if value.len() > 256 {
        return Err(format!("{field} must be at most 256 bytes"));
    }
    if value.chars().any(char::is_control) {
        return Err(format!("{field} must not contain control characters"));
    }
    Ok(())
}

const MAX_ORG_ID_BYTES: usize = 128;

/// Whether a provider organization id can be stored and exposed as a listing key.
pub fn is_valid_org_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ORG_ID_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

#[cfg(test)]
mod org_id_tests {
    use super::*;

    #[test]
    fn org_id_accepts_128_bytes_and_refuses_129_empty_and_disallowed_bytes() {
        assert!(is_valid_org_id("org-AZaz09_1.2:3"));
        assert!(is_valid_org_id(&"a".repeat(128)));
        assert!(!is_valid_org_id(&"a".repeat(129)));
        assert!(!is_valid_org_id(""));
        for invalid in ["a/b", " a", "a ", "a\t", "a\u{200b}", "aé"] {
            assert!(!is_valid_org_id(invalid));
        }
    }
}

/// The vault's typed, at-rest view of one credential. Encrypted as one unit; only
/// `payload` is ever returned to a consumer.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultRecord {
    /// Schema version of this record body (see [`RECORD_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// What kind of credential this is.
    pub kind: CredentialKind,
    /// Where the credential was acquired from: `opencode` | `pi` | `antigravity` |
    /// `operator`. Provenance for audit and import reconciliation.
    pub source: String,
    /// Monotonic version, bumped on every write/refresh. Mirrored to a plaintext
    /// column and bound into the cipher AAD (see the module docs).
    pub record_version: u64,
    /// Access-token / credential expiry as a Unix timestamp in milliseconds, when
    /// known. Drives refresh-on-`get`.
    pub expires_at_ms: Option<i64>,
    /// Names the bounded refresh adapter to use (e.g. `anthropic`), when this
    /// credential is refreshable. `None` for non-refreshable kinds.
    pub refresh_adapter: Option<String>,
    /// The canonical OAuth credential, present when `kind == Oauth`.
    pub oauth: Option<OAuthCredential>,
    /// The exact audience of a generic MCP login. Refresh reads it from the
    /// sealed record, never from the inventory projection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// The authorization server that an MCP sign-in was made with. Refresh doesn't need
    /// it, and every new sign-in discovers it again. `None` for every sign-in sealed
    /// before this field existed; older decoders drop it when they reseal the record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// The scopes an MCP server granted, sorted and without duplicates. `None` when
    /// they are unknown, as for every sign-in sealed before this field existed.
    /// `oauth.scopes` of such a sign-in is only what was requested. Older decoders
    /// drop this field when they reseal the record, which makes it unknown again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub granted_scopes: Option<Vec<String>>,
    /// The opaque bytes returned to a consumer verbatim by a `get`. For an OAuth
    /// credential this is typically the serialized form the consumer expects (e.g.
    /// the access token / an auth header value); the vault does not interpret it.
    pub payload: SecretBytes,
    /// Non-secret account identity captured at login. `default` so records sealed
    /// before this field existed decode with an empty identity (additive schema
    /// evolution under the same `schema_version`, like any other optional field).
    #[serde(default, skip_serializing_if = "RecordIdentity::is_empty")]
    pub identity: RecordIdentity,
    /// Additive JSON metadata: older decoders ignore this field under schema 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_plan: Option<crate::plan_detection::DetectedPlan>,
    /// First observation of the current detected tier, not the latest refresh.
    /// Old records remain unknown until the tier changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_plan_tier_observed_at_ms: Option<i64>,
    /// Opt-in signature history for signing keys. Sealed with the key so policy
    /// cannot be changed independently of the credential; old records default off.
    #[serde(default, skip_serializing_if = "signature_audit_disabled")]
    pub audit_each_signature: bool,
    /// Permit signing through the authenticated operator admin plane. Sealed with
    /// the key; old records default off. Operator signatures are always audited.
    #[serde(default, skip_serializing_if = "signature_audit_disabled")]
    pub operator_sign: bool,
    /// Agent SSH enrollment is sealed with the key; generic record writes cannot
    /// grant it. Old records and older decoders leave the key unenrolled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_ssh: Option<AgentSsh>,
    /// The 32 random bytes from which each paired phone's alert secret is derived.
    /// Only a sender key for phone alerts (`kem:mac-push:<n>`) has one, made together
    /// with the key. A record sealed before this field existed stays without one. Older
    /// decoders ignore the field, and drop it when they reseal the record's body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_root: Option<SecretBytes>,
}

/// The complete target set authorized for agent SSH authentication.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AgentSsh {
    pub targets: Vec<AgentSshTarget>,
}

/// A canonical host, optionally restricted to one login name and port.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AgentSshTarget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

/// DNS labels in SSH destinations contain only letters, digits and hyphens.
pub const MAX_SSH_DNS_LABEL_BYTES: usize = 63;

impl AgentSsh {
    /// Validate before sorting, so duplicates are refused rather than merged.
    pub fn canonicalized(mut self) -> Result<Self, crate::agent_secret::ValidationError> {
        use crate::agent_secret::{ValidationError::InvalidParams, MAX_LOCAL_PROGRAM_TARGETS};
        if self.targets.is_empty() || self.targets.len() > MAX_LOCAL_PROGRAM_TARGETS {
            return Err(InvalidParams);
        }
        let mut ordered = std::collections::BTreeMap::new();
        for target in self.targets {
            target.validate()?;
            let bytes = serde_json::to_value(&target)
                .and_then(|value| serde_json::to_vec(&value))
                .map_err(|_| InvalidParams)?;
            if ordered.insert(bytes, target).is_some() {
                return Err(InvalidParams);
            }
        }
        self.targets = ordered.into_values().collect();
        Ok(self)
    }
}

impl AgentSshTarget {
    pub fn validate(&self) -> Result<(), crate::agent_secret::ValidationError> {
        use crate::agent_secret::{
            validate_local_user, ValidationError::InvalidParams, MAX_SECRET_HOST_BYTES,
        };
        if let Some(user) = &self.user {
            validate_local_user(user)?;
        }
        if self.port == Some(0) {
            return Err(InvalidParams);
        }
        if self.host.is_empty() || self.host.len() > MAX_SECRET_HOST_BYTES {
            return Err(InvalidParams);
        }
        if self.host.contains(':') {
            let address = self
                .host
                .parse::<std::net::Ipv6Addr>()
                .map_err(|_| InvalidParams)?;
            if address.to_string() != self.host {
                return Err(InvalidParams);
            }
        } else if self.host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            self.host
                .parse::<std::net::Ipv4Addr>()
                .map_err(|_| InvalidParams)?;
        } else if !self.host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= MAX_SSH_DNS_LABEL_BYTES
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        }) {
            return Err(InvalidParams);
        }
        Ok(())
    }
}

fn signature_audit_disabled(enabled: &bool) -> bool {
    !enabled
}

/// Redacted `Debug`, because the derived one printed the secret this struct exists to
/// protect -- and printed it NEXT TO the same secret already redacted.
///
/// Measured on the derived impl before this replaced it, one record, one line:
///
/// ```text
/// oauth: Some(OAuthCredential { access_token: "<redacted>", refresh_token: "<redacted>" })
/// payload: [115, 107, 45, 83, 69, 67, 82, 69, 84, 45, 65, 67, 67, 69, 83, 83]
/// ```
///
/// Those bytes are `sk-SECRET-ACCESS`: for an OAuth record the payload IS typically the
/// access token, so `OAuthCredential`'s careful redaction was defeated by the field
/// beside it. Two disclosure policies inside one struct, and the weaker one wins for any
/// reader who formats the whole record.
///
/// A byte array is the worst possible shape for this. A reader skimming a log sees
/// numeric noise rather than something secret-shaped, so it does not trigger the alarm a
/// quoted token would -- while being trivially decodable by anyone who wants to.
///
/// No current call site formats a `VaultRecord`, so this is a latent hazard rather than a
/// live leak. It is worth closing anyway: the whole value of a redaction convention is
/// that a future `{:?}` added in a hurry is safe by default, and a convention with a hole
/// in it teaches the wrong lesson to whoever reads it next.
impl std::fmt::Debug for VaultRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultRecord")
            .field("schema_version", &self.schema_version)
            .field("kind", &self.kind)
            .field("source", &self.source)
            .field("record_version", &self.record_version)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("refresh_adapter", &self.refresh_adapter)
            // Delegates to OAuthCredential's own redacting impl.
            .field("oauth", &self.oauth)
            .field("payload", &"<redacted>")
            // Non-secret by design: email and org name are returned to consumers as
            // display metadata on every `get`.
            .field("identity", &self.identity)
            .field("audit_each_signature", &self.audit_each_signature)
            .field("operator_sign", &self.operator_sign)
            .field("agent_ssh", &self.agent_ssh)
            // `push_root` is left out: not even its presence is shown.
            .finish()
    }
}

impl VaultRecord {
    /// Construct an OAuth record at version 1 from a canonical credential and the
    /// opaque payload a consumer should receive. `expires_at_ms` is taken from the
    /// credential so freshness logic has it without decrypting `oauth`.
    pub fn new_oauth(
        source: impl Into<String>,
        refresh_adapter: impl Into<String>,
        oauth: OAuthCredential,
        payload: impl Into<SecretBytes>,
    ) -> Self {
        let expires_at_ms = oauth.expires_at_ms;
        let refresh_adapter = refresh_adapter.into();
        // An xAI token without a plan number reports nothing, so a new record gets no
        // observation from it. A ChatGPT record always notes that its token was read.
        let detected_plan =
            crate::plan_detection::access_token_plan(&refresh_adapter, oauth.access_token.expose())
                .filter(|plan| refresh_adapter != "xai" || plan.raw.is_some());
        VaultRecord {
            schema_version: RECORD_SCHEMA_VERSION,
            kind: CredentialKind::Oauth,
            source: source.into(),
            record_version: 1,
            expires_at_ms,
            refresh_adapter: Some(refresh_adapter),
            oauth: Some(oauth),
            resource: None,
            issuer: None,
            granted_scopes: None,
            payload: payload.into(),
            identity: RecordIdentity::default(),
            detected_plan,
            detected_plan_tier_observed_at_ms: None,
            audit_each_signature: false,
            operator_sign: false,
            agent_ssh: None,
            push_root: None,
        }
    }

    /// Attach non-secret account identity (builder-style, used by login flows that
    /// capture identity from the exchange response).
    ///
    /// AN EMAIL WITH NO `account_id` IS NORMALISED AWAY HERE rather than stored,
    /// because that shape is worse than storing nothing: the read surface serves
    /// `account_id` as the identity consumers resolve and `email` as display, so the
    /// record would render a value while resolving nothing and a consumer labelling
    /// per account would collapse its accounts into one unlabelled entry -- a symptom
    /// that reads as "identity was never captured".
    ///
    /// Enforced at the sink rather than trusted at each source, because the capture
    /// sites do not share a shape. `account_id` comes from several places: Anthropic's
    /// inline account uuid and ChatGPT's token claim at OAuth login, the user id (or
    /// email) in Meta's device-login key reply, the account email for Google-family
    /// logins and imports, and values an operator types (`import`/`set-identity`
    /// `--account-id`, and the Cloudflare account id an API-key login asks for).
    /// `email` has a further source of its own (any OIDC `id_token`), so a provider
    /// that returns an id_token without any account form produces the bad shape without
    /// anyone writing it deliberately. xAI requests `openid`+`email` and matches no
    /// account form, so it is one provider-side response change away from doing
    /// exactly that.
    ///
    /// Normalising beats refusing: an identity is display metadata, and failing a
    /// login over it would trade a labelling gap for a lost credential.
    pub fn with_identity(mut self, identity: RecordIdentity) -> Self {
        self.identity = identity.normalized();
        self
    }

    /// Construct a static (non-refreshable) record at version 1: an API key, DSN,
    /// session cookie, or opaque blob. No OAuth, no refresh adapter.
    pub fn new_static(
        kind: CredentialKind,
        source: impl Into<String>,
        payload: Vec<u8>,
        expires_at_ms: Option<i64>,
    ) -> Self {
        debug_assert!(
            !matches!(kind, CredentialKind::Oauth),
            "new_static is for non-oauth kinds; use new_oauth for oauth"
        );
        VaultRecord {
            schema_version: RECORD_SCHEMA_VERSION,
            kind,
            source: source.into(),
            record_version: 1,
            expires_at_ms,
            refresh_adapter: None,
            oauth: None,
            resource: None,
            issuer: None,
            granted_scopes: None,
            payload: payload.into(),
            identity: RecordIdentity::default(),
            detected_plan: None,
            detected_plan_tier_observed_at_ms: None,
            audit_each_signature: false,
            operator_sign: false,
            agent_ssh: None,
            push_root: None,
        }
    }

    /// Construct a manually captured session-cookie record. Cookie headers cannot
    /// carry `Set-Cookie` expiry attributes, so their expiry stays absent and provider
    /// rejection is reported through the normal auth-failure path.
    pub fn new_cookie(source: impl Into<String>, payload: Vec<u8>) -> Self {
        Self::new_static(CredentialKind::Cookie, source, payload, None)
    }

    /// Whether this record's credential is refreshable (OAuth with an adapter).
    pub fn is_refreshable(&self) -> bool {
        self.kind == CredentialKind::Oauth && self.refresh_adapter.is_some() && self.oauth.is_some()
    }

    pub fn is_claude_login(&self) -> bool {
        self.kind == CredentialKind::Oauth && self.refresh_adapter.as_deref() == Some("anthropic")
    }

    /// An Anthropic OAuth token with a known end date and no refresh token.
    /// These records still satisfy `is_refreshable` for federation eligibility.
    pub fn is_long_lived(&self) -> bool {
        self.is_claude_login()
            && self.expires_at_ms.is_some()
            && self
                .oauth
                .as_ref()
                .is_some_and(|oauth| oauth.refresh_token.expose().is_empty())
    }

    /// A login that the vault can't renew and whose end is known: a 1-year Claude token,
    /// or an MCP login whose server gave no refresh token. The person has to sign in
    /// again when it ends.
    pub fn ends_without_renewal(&self) -> bool {
        self.is_long_lived()
            || (self.kind == CredentialKind::Oauth
                && self.refresh_adapter.as_deref() == Some("mcp")
                && self.expires_at_ms.is_some()
                && self
                    .oauth
                    .as_ref()
                    .is_some_and(|oauth| oauth.refresh_token.expose().trim().is_empty()))
    }

    /// Serialize the record body to the bytes that get encrypted. JSON is used for
    /// forward-compatible, self-describing field evolution under `schema_version`.
    pub fn encode(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    /// Decode a record body from decrypted plaintext bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_account_id_compatibility_splits_only_the_first_colon() {
        for (left, right, matches) in [
            ("uuid", "uuid:org", true),
            ("uuid:org", "uuid:org", true),
            ("uuid:org", "uuid:other", false),
            ("uuid:org", "other:org", false),
            ("uuid:", "uuid", true),
            ("uuid:", "uuid:", true),
            ("uuid:", "uuid:org", false),
            ("uuid:org:team", "uuid", true),
            ("uuid:org:team", "uuid:org:team", true),
            ("uuid:org:team", "uuid:org:other", false),
        ] {
            assert_eq!(account_ids_match(Some(left), Some(right), true), matches);
            assert_eq!(account_ids_match(Some(right), Some(left), true), matches);
        }
        assert!(account_ids_match(None, None, true));
        assert!(!account_ids_match(None, Some("uuid:org"), true));
        assert!(!account_ids_match(Some("uuid"), Some("uuid:org"), false));
        assert!(account_ids_match(Some("uuid:org"), Some("uuid:org"), false));
    }

    /// The payload never reaches a `Debug` rendering, in EITHER shape it could take.
    ///
    /// THE OBVIOUS VERSION OF THIS TEST PASSES ON THE BROKEN IMPL, which is the whole
    /// reason it is written this way. The derived `Debug` printed `payload: [115, 107,
    /// 45, ...]`, so a test asserting the secret's TEXT is absent finds nothing and goes
    /// green against the exact code it exists to reject. The leak and the assertion were
    /// looking at different encodings of the same bytes.
    ///
    /// So it asserts on the byte rendering too, and asserts the redaction marker IS
    /// present -- otherwise an impl that rendered nothing at all would also pass.
    #[test]
    fn debug_never_renders_payload_bytes_in_any_encoding() {
        let secret = b"sk-SECRET-ACCESS";
        let rec =
            VaultRecord::new_static(CredentialKind::ApiKey, "operator", secret.to_vec(), None);
        let rendered = format!("{rec:?}");

        assert!(
            !rendered.contains("sk-SECRET-ACCESS"),
            "the payload rendered as text: {rendered}"
        );
        // The shape the DERIVED impl actually produced. Without this arm the test is
        // green on the defect.
        let as_bytes = secret
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        assert!(
            !rendered.contains(&as_bytes),
            "the payload rendered as a byte array, which is the form the derived impl \
             leaked and the form a reader mistakes for noise: {rendered}"
        );
        assert!(rendered.contains("<redacted>"));
        let shorter =
            VaultRecord::new_static(CredentialKind::ApiKey, "operator", b"x".to_vec(), None);
        assert_eq!(
            rendered,
            format!("{shorter:?}"),
            "payload length must not affect Debug"
        );
    }

    /// The phone-alert root is neither printed nor hinted at, survives a round trip, and
    /// doesn't change the bytes of a record without one.
    #[test]
    fn a_push_root_is_not_in_debug_and_an_absent_one_is_not_encoded() {
        let plain = VaultRecord::new_static(CredentialKind::KemKey, "t", b"key".to_vec(), None);
        let mut rooted = plain.clone();
        rooted.push_root = Some(SecretBytes::new(vec![0xa7; 32]));
        assert_eq!(format!("{rooted:?}"), format!("{plain:?}"));

        let body = String::from_utf8(plain.encode().unwrap()).unwrap();
        assert!(!body.contains("push_root"), "{body}");
        assert_eq!(
            VaultRecord::decode(body.as_bytes()).unwrap().push_root,
            None
        );
        assert_eq!(
            VaultRecord::decode(&rooted.encode().unwrap()).unwrap(),
            rooted
        );
    }

    /// An older vault reads a record with a root as the ordinary KEM key it knows.
    #[test]
    fn a_decoder_without_the_push_root_field_still_reads_the_key() {
        #[derive(Deserialize)]
        struct OlderRecord {
            kind: CredentialKind,
            payload: SecretBytes,
        }
        let mut record =
            VaultRecord::new_static(CredentialKind::KemKey, "t", b"key".to_vec(), None);
        record.push_root = Some(SecretBytes::new(vec![7; 32]));
        let older: OlderRecord = serde_json::from_slice(&record.encode().unwrap()).unwrap();
        assert_eq!(older.kind, CredentialKind::KemKey);
        assert_eq!(older.payload, record.payload);
    }

    /// The identity shape that looks captured and serves as though it was not.
    ///
    /// `email` alone type-checks, stores, and serves — and then a consumer joining on
    /// `account_id` resolves nothing, so its accounts collapse into one unlabelled
    /// entry. The symptom is indistinguishable from never having captured an identity,
    /// which is why this is a predicate a capture site can be tested against rather
    /// than a sentence in a doc comment.
    #[test]
    fn an_email_without_an_account_id_is_not_servable() {
        let email_only = RecordIdentity {
            account_id: None,
            email: Some("a@x.com".into()),
            org_name: None,
            ..Default::default()
        };
        assert!(
            !email_only.is_servable(),
            "email alone renders a value while resolving no identity"
        );

        // THE DISAMBIGUATORS: a predicate that simply returned false would satisfy the
        // assertion above. Each of these is a shape that MUST stay servable.
        assert!(
            RecordIdentity {
                account_id: Some("a@x.com".into()),
                email: Some("a@x.com".into()),
                org_name: None,
                ..Default::default()
            }
            .is_servable(),
            "an email in both fields is the correct shape for an opaque-token provider"
        );
        assert!(
            RecordIdentity {
                account_id: Some("acct-uuid".into()),
                email: None,
                org_name: None,
                ..Default::default()
            }
            .is_servable(),
            "an account_id with no email is fine — identity resolves"
        );
        assert!(
            RecordIdentity::default().is_servable(),
            "a record that captured nothing is not the failure being described: it \
             claims no identity, so nothing is misled"
        );
    }

    /// The sink drops an email that arrives without an `account_id`.
    ///
    /// The predicate alone only describes the bad shape; this is what stops it being
    /// STORED. Three capture sites write identities and they do not share a shape, so
    /// checking each source is a rule someone has to remember at a fourth -- and the
    /// site most likely to produce it (an OIDC id_token from a provider with no
    /// account claim) reaches the bad shape without anyone writing it deliberately.
    #[test]
    fn an_email_without_an_account_id_is_not_stored_on_the_record() {
        let record = VaultRecord::new_static(CredentialKind::ApiKey, "t", b"k".to_vec(), None)
            .with_identity(RecordIdentity {
                account_id: None,
                email: Some("a@x.com".into()),
                org_name: Some("Acme".into()),
                ..Default::default()
            });
        assert_eq!(
            record.identity.email, None,
            "an email that resolves no identity must not be stored: it renders a \
             value while labelling nothing"
        );
        assert_eq!(
            record.identity.org_name.as_deref(),
            Some("Acme"),
            "org_name is display-only and independent -- dropping it too would lose \
             information for no reason"
        );

        // THE DISAMBIGUATOR: a sink that dropped every identity would satisfy the
        // assertion above. A servable identity must survive intact.
        let kept = VaultRecord::new_static(CredentialKind::ApiKey, "t", b"k".to_vec(), None)
            .with_identity(RecordIdentity {
                account_id: Some("acct-1".into()),
                email: Some("a@x.com".into()),
                org_name: None,
                ..Default::default()
            });
        assert_eq!(kept.identity.account_id.as_deref(), Some("acct-1"));
        assert_eq!(kept.identity.email.as_deref(), Some("a@x.com"));
    }

    fn oauth_cred() -> OAuthCredential {
        OAuthCredential {
            access_token: "a".to_string().into(),
            refresh_token: "r".to_string().into(),
            expires_at_ms: Some(123),
            token_url: "https://t.test/token".into(),
            client_id: Some("c".into()),
            client_secret: None,
            service_resource: None,
            scopes: vec![],
        }
    }

    #[test]
    fn oauth_record_round_trips_and_is_refreshable() {
        let r = VaultRecord::new_oauth("opencode", "anthropic", oauth_cred(), b"payload".to_vec());
        assert_eq!(r.schema_version, RECORD_SCHEMA_VERSION);
        assert_eq!(r.record_version, 1);
        assert_eq!(r.expires_at_ms, Some(123), "expiry mirrored from oauth");
        assert!(r.is_refreshable());
        let bytes = r.encode().unwrap();
        let back = VaultRecord::decode(&bytes).unwrap();
        assert_eq!(r, back);
    }

    #[test]
    fn only_anthropic_oauth_with_empty_refresh_token_and_recorded_expiry_is_long_lived() {
        let mut oauth = oauth_cred();
        oauth.refresh_token = String::new().into();
        let long_lived =
            VaultRecord::new_oauth("opencode", "anthropic", oauth, b"payload".to_vec());
        assert!(long_lived.is_long_lived());
        assert!(long_lived.is_refreshable(), "still eligible for federation");
        assert!(long_lived.ends_without_renewal());

        let other_records = [
            VaultRecord {
                kind: CredentialKind::ApiKey,
                ..long_lived.clone()
            },
            VaultRecord {
                refresh_adapter: Some("openai".into()),
                ..long_lived.clone()
            },
            VaultRecord {
                expires_at_ms: None,
                ..long_lived.clone()
            },
            VaultRecord {
                oauth: Some(oauth_cred()),
                ..long_lived.clone()
            },
            VaultRecord {
                oauth: None,
                ..long_lived
            },
        ];
        for record in other_records {
            assert!(!record.is_long_lived(), "{record:?}");
        }
    }

    #[test]
    fn an_mcp_login_ends_without_renewal_only_without_a_refresh_token_and_with_an_end() {
        for (adapter, refresh_token, end, expected) in [
            ("mcp", "", Some(123), true),
            ("mcp", "", None, false),
            ("mcp", "r", Some(123), false),
            ("openai", "", Some(123), false),
        ] {
            let oauth = OAuthCredential {
                refresh_token: refresh_token.to_owned().into(),
                expires_at_ms: end,
                ..oauth_cred()
            };
            let record = VaultRecord::new_oauth("login", adapter, oauth, b"payload".to_vec());
            assert_eq!(record.ends_without_renewal(), expected, "{adapter} {end:?}");
            assert!(!record.is_long_lived());
        }
    }

    #[test]
    fn static_record_is_not_refreshable() {
        let r =
            VaultRecord::new_static(CredentialKind::ApiKey, "operator", b"sk-123".to_vec(), None);
        assert!(!r.is_refreshable());
        assert!(r.oauth.is_none());
        assert!(r.refresh_adapter.is_none());
        let back = VaultRecord::decode(&r.encode().unwrap()).unwrap();
        assert_eq!(r, back);
    }

    #[test]
    fn cookie_record_preserves_opaque_bytes_without_expiry_or_identity() {
        let payload = b" session=abc=123; preference=space value; ending=%".to_vec();
        let record = VaultRecord::new_cookie("operator", payload.clone());

        assert_eq!(record.kind, CredentialKind::Cookie);
        assert_eq!(record.payload.expose(), &payload);
        assert_eq!(record.expires_at_ms, None);
        assert_eq!(record.identity, RecordIdentity::default());
        assert!(!record.is_refreshable());
        assert_eq!(
            VaultRecord::decode(&record.encode().unwrap()).unwrap(),
            record
        );
    }

    /// Pre-cookie record bodies used only the enum strings below. Seal those exact old
    /// plaintexts, then reopen and decode them to prove the additive enum variant does
    /// not make a persisted record of any pre-existing kind unreadable.
    #[test]
    fn existing_sealed_record_bodies_decode_after_adding_cookie_kind() {
        use crate::envelope::{open, seal, RecordBinding};
        use crate::key::{MasterKey, MASTER_KEY_LEN};

        let old_records: &[(CredentialKind, &[u8])] = &[
            (
                CredentialKind::Oauth,
                br#"{"schema_version":1,"kind":"oauth","source":"old","record_version":1,"expires_at_ms":123,"refresh_adapter":"old","oauth":{"access_token":"a","refresh_token":"r","expires_at_ms":123,"token_url":"https://example.invalid/token","client_id":null,"scopes":[]},"payload":[111,108,100]}"#,
            ),
            (CredentialKind::ApiKey, br#"{"schema_version":1,"kind":"api_key","source":"old","record_version":1,"expires_at_ms":null,"refresh_adapter":null,"oauth":null,"payload":[111,108,100]}"#),
            (CredentialKind::Dsn, br#"{"schema_version":1,"kind":"dsn","source":"old","record_version":1,"expires_at_ms":null,"refresh_adapter":null,"oauth":null,"payload":[111,108,100]}"#),
            (CredentialKind::Opaque, br#"{"schema_version":1,"kind":"opaque","source":"old","record_version":1,"expires_at_ms":null,"refresh_adapter":null,"oauth":null,"payload":[111,108,100]}"#),
            (CredentialKind::SigningKey, br#"{"schema_version":1,"kind":"signing_key","source":"old","record_version":1,"expires_at_ms":null,"refresh_adapter":null,"oauth":null,"payload":[111,108,100]}"#),
        ];
        let key = MasterKey::from_bytes([42; MASTER_KEY_LEN]);

        for (index, (expected_kind, old_body)) in old_records.iter().enumerate() {
            let id = format!("old:{index}");
            let binding = RecordBinding {
                credential_id: &id,
                record_version: 1,
            };
            let sealed = seal(&key, old_body, &binding).expect("seal historic body");
            let reopened = open(&key, &sealed, &binding).expect("open historic body");
            let record = VaultRecord::decode(&reopened).expect("decode historic body");
            assert_eq!(record.kind, *expected_kind, "historic {id} kind survives");
            assert_eq!(record.payload.expose(), b"old");
        }
    }

    #[test]
    fn held_key_kinds_are_never_ordinary_payloads() {
        for kind in [CredentialKind::SigningKey, CredentialKind::KemKey] {
            assert!(kind.is_vault_held_key());
            assert!(!kind.payload_gettable());
        }
        for kind in [
            CredentialKind::Oauth,
            CredentialKind::ApiKey,
            CredentialKind::Dsn,
            CredentialKind::Cookie,
            CredentialKind::Opaque,
        ] {
            assert!(!kind.is_vault_held_key());
            assert!(kind.payload_gettable());
        }
        assert_eq!(
            serde_json::to_string(&CredentialKind::KemKey).unwrap(),
            "\"kem_key\""
        );
    }

    #[test]
    fn token_key_kind_is_not_a_held_key_or_an_ordinary_payload() {
        let kind = CredentialKind::TokenKey;
        assert_eq!(kind.as_str(), "token_key");
        assert_eq!(serde_json::to_string(&kind).unwrap(), "\"token_key\"");
        assert_eq!(
            serde_json::from_str::<CredentialKind>("\"token_key\"").unwrap(),
            kind
        );
        assert!(!kind.is_vault_held_key());
        assert!(!kind.payload_gettable());
    }

    #[test]
    fn kind_serializes_snake_case() {
        let json = serde_json::to_string(&CredentialKind::ApiKey).unwrap();
        assert_eq!(json, "\"api_key\"");
        assert_eq!(
            serde_json::to_string(&CredentialKind::Cookie).unwrap(),
            "\"cookie\""
        );
    }

    #[test]
    fn identity_validation_rejects_whitespace_only_optional_labels() {
        for (field, identity) in [
            (
                "email",
                RecordIdentity {
                    account_id: Some("acct".into()),
                    email: Some(" \t ".into()),
                    org_name: None,
                    ..Default::default()
                },
            ),
            (
                "org_name",
                RecordIdentity {
                    account_id: Some("acct".into()),
                    email: None,
                    org_name: Some("   ".into()),
                    ..Default::default()
                },
            ),
        ] {
            assert!(
                identity.validate().is_err(),
                "whitespace-only {field} must be rejected"
            );
        }
    }
}

#[cfg(test)]
mod plan_rollback_tests {
    use super::*;

    // A copy of VaultRecord as it was before `detected_plan` existed, every field
    // reproduced, standing in for an older binary after a rollback. It ignores unknown
    // JSON fields, so it reads a record carrying `detected_plan` without error and drops
    // that field when it rewrites the tokens.
    #[derive(Deserialize, Serialize)]
    struct LegacyRecord {
        schema_version: u32,
        kind: CredentialKind,
        source: String,
        record_version: u64,
        expires_at_ms: Option<i64>,
        refresh_adapter: Option<String>,
        oauth: Option<OAuthCredential>,
        payload: SecretBytes,
        #[serde(default, skip_serializing_if = "RecordIdentity::is_empty")]
        identity: RecordIdentity,
    }

    #[test]
    fn sealed_detection_is_readable_by_the_4ddc294_record_decoder() {
        let mut record =
            VaultRecord::new_static(CredentialKind::ApiKey, "login", b"secret".to_vec(), None);
        record.detected_plan = Some(crate::plan_detection::DetectedPlan {
            tier: Some("pro_200".into()),
            raw: Some("pro".into()),
            observed_at_ms: 123,
        });
        let bytes = record.encode().unwrap();
        assert!(serde_json::from_slice::<serde_json::Value>(&bytes)
            .unwrap()
            .get("detected_plan")
            .is_some());
        let legacy: LegacyRecord = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(legacy.schema_version, RECORD_SCHEMA_VERSION);
        assert_eq!(legacy.payload.expose(), b"secret");
        let roundtrip = VaultRecord::decode(&serde_json::to_vec(&legacy).unwrap()).unwrap();
        assert_eq!(roundtrip.detected_plan, None);
        assert_eq!(roundtrip.payload, record.payload);
    }
}

#[cfg(test)]
mod signature_audit_rollback_tests {
    use super::*;

    // The schema-1 decoder before signature auditing, including plan metadata.
    // Unknown JSON fields must remain readable during a binary rollback.
    #[derive(Deserialize, Serialize)]
    struct LegacyRecord {
        schema_version: u32,
        kind: CredentialKind,
        source: String,
        record_version: u64,
        expires_at_ms: Option<i64>,
        refresh_adapter: Option<String>,
        oauth: Option<OAuthCredential>,
        payload: SecretBytes,
        #[serde(default, skip_serializing_if = "RecordIdentity::is_empty")]
        identity: RecordIdentity,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detected_plan: Option<crate::plan_detection::DetectedPlan>,
    }

    #[test]
    fn signature_audit_flag_is_additive_and_readable_by_the_previous_decoder() {
        let mut record = VaultRecord::new_static(
            CredentialKind::SigningKey,
            "operator",
            b"key bytes".to_vec(),
            None,
        );
        let old_bytes = record.encode().unwrap();
        assert!(!serde_json::from_slice::<serde_json::Value>(&old_bytes)
            .unwrap()
            .as_object()
            .unwrap()
            .contains_key("audit_each_signature"));
        assert!(
            !VaultRecord::decode(&old_bytes)
                .unwrap()
                .audit_each_signature
        );

        record.audit_each_signature = true;
        let bytes = record.encode().unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["audit_each_signature"],
            true
        );
        assert_eq!(VaultRecord::decode(&bytes).unwrap(), record);
        let legacy: LegacyRecord =
            serde_json::from_slice(&bytes).expect("rollback decoder must read the flag");
        assert_eq!(legacy.schema_version, 1);
        assert_eq!(legacy.kind, CredentialKind::SigningKey);
        assert_eq!(legacy.payload, record.payload);
        let rewritten = VaultRecord::decode(&serde_json::to_vec(&legacy).unwrap()).unwrap();
        assert!(
            !rewritten.audit_each_signature,
            "older rewrites drop the policy"
        );
        assert_eq!(rewritten.payload, record.payload);
    }
}

#[cfg(test)]
mod operator_sign_rollback_tests {
    use super::*;

    // The schema-1 decoder immediately before operator signing. A rollback can
    // read a flagged record, but rewriting it must drop operator permission.
    #[derive(Deserialize, Serialize)]
    struct LegacyRecord {
        schema_version: u32,
        kind: CredentialKind,
        source: String,
        record_version: u64,
        expires_at_ms: Option<i64>,
        refresh_adapter: Option<String>,
        oauth: Option<OAuthCredential>,
        payload: SecretBytes,
        #[serde(default, skip_serializing_if = "RecordIdentity::is_empty")]
        identity: RecordIdentity,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detected_plan: Option<crate::plan_detection::DetectedPlan>,
        #[serde(default, skip_serializing_if = "signature_audit_disabled")]
        audit_each_signature: bool,
    }

    #[test]
    fn operator_sign_flag_is_additive_and_readable_by_the_previous_decoder() {
        let mut record = VaultRecord::new_static(
            CredentialKind::SigningKey,
            "operator",
            b"key bytes".to_vec(),
            None,
        );
        let old_bytes = record.encode().unwrap();
        assert!(!serde_json::from_slice::<serde_json::Value>(&old_bytes)
            .unwrap()
            .as_object()
            .unwrap()
            .contains_key("operator_sign"));
        assert!(!VaultRecord::decode(&old_bytes).unwrap().operator_sign);

        record.operator_sign = true;
        record.audit_each_signature = true;
        let bytes = record.encode().unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["operator_sign"],
            true
        );
        assert_eq!(VaultRecord::decode(&bytes).unwrap(), record);
        assert!(format!("{record:?}").contains("operator_sign: true"));
        let legacy: LegacyRecord =
            serde_json::from_slice(&bytes).expect("rollback decoder must read the flag");
        assert_eq!(legacy.schema_version, 1);
        assert_eq!(legacy.payload, record.payload);
        let rewritten = VaultRecord::decode(&serde_json::to_vec(&legacy).unwrap()).unwrap();
        assert!(
            !rewritten.operator_sign,
            "older rewrites drop operator permission"
        );
        assert!(rewritten.audit_each_signature);
        assert_eq!(rewritten.payload, record.payload);
    }
}

#[cfg(test)]
mod agent_ssh_tests {
    use super::*;

    #[test]
    fn agent_ssh_is_additive_and_readable_by_the_previous_decoder() {
        #[derive(Deserialize, Serialize)]
        struct PreviousRecord {
            schema_version: u32,
            kind: CredentialKind,
            source: String,
            record_version: u64,
            expires_at_ms: Option<i64>,
            refresh_adapter: Option<String>,
            oauth: Option<OAuthCredential>,
            payload: SecretBytes,
            #[serde(default)]
            identity: RecordIdentity,
            #[serde(default)]
            detected_plan: Option<crate::plan_detection::DetectedPlan>,
            #[serde(default)]
            detected_plan_tier_observed_at_ms: Option<i64>,
            #[serde(default)]
            audit_each_signature: bool,
            #[serde(default)]
            operator_sign: bool,
        }
        let mut record =
            VaultRecord::new_static(CredentialKind::SigningKey, "operator", vec![42], None);
        record.operator_sign = true;
        record.audit_each_signature = true;
        let old_bytes = record.encode().unwrap();
        assert!(!serde_json::from_slice::<serde_json::Value>(&old_bytes)
            .unwrap()
            .as_object()
            .unwrap()
            .contains_key("agent_ssh"));
        assert!(VaultRecord::decode(&old_bytes).unwrap().agent_ssh.is_none());
        record.agent_ssh = Some(AgentSsh {
            targets: vec![target("::1")],
        });
        let bytes = record.encode().unwrap();
        assert_eq!(VaultRecord::decode(&bytes).unwrap(), record);
        let previous: PreviousRecord = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(previous.payload, record.payload);
        let rewritten = VaultRecord::decode(&serde_json::to_vec(&previous).unwrap()).unwrap();
        assert!(rewritten.agent_ssh.is_none());
        assert!(rewritten.operator_sign && rewritten.audit_each_signature);
    }

    fn target(host: &str) -> AgentSshTarget {
        AgentSshTarget {
            user: None,
            host: host.into(),
            port: None,
        }
    }

    #[test]
    fn agent_ssh_targets_are_closed_canonical_unique_and_bounded() {
        let targets: Vec<_> = (1..=16).map(|i| target(&format!("192.0.2.{i}"))).collect();
        assert_eq!(
            AgentSsh {
                targets: targets.clone()
            }
            .canonicalized()
            .unwrap()
            .targets
            .len(),
            16
        );
        let mut over = targets;
        over.push(target("192.0.2.17"));
        assert!(AgentSsh { targets: over }.canonicalized().is_err());
        assert!(AgentSsh { targets: vec![] }.canonicalized().is_err());
        assert!(AgentSsh {
            targets: vec![target("::1"), target("::1")]
        }
        .canonicalized()
        .is_err());
        for host in [
            "EXAMPLE.COM",
            "example.com.",
            "*.example.com",
            "[::1]",
            "2001:0db8::1",
            "",
            "1.2.3.999",
        ] {
            assert!(target(host).validate().is_err(), "{host}");
        }
        for user in ["-root", "", "a@b", "root\n"] {
            let mut entry = target("::1");
            entry.user = Some(user.into());
            assert!(entry.validate().is_err());
        }
        let mut entry = target("::1");
        for port in [1, 65535] {
            entry.port = Some(port);
            assert!(entry.validate().is_ok());
        }
        entry.port = Some(0);
        assert!(entry.validate().is_err());
        assert!(serde_json::from_str::<AgentSshTarget>(r#"{"host":"::1","extra":1}"#).is_err());
        let mut a = target("192.0.2.1");
        a.user = Some("root".into());
        a.port = Some(22);
        let b = target("::1");
        // RFC 8785 sorts object keys: host precedes port and user, not struct order.
        assert_eq!(
            AgentSsh {
                targets: vec![b.clone(), a.clone()]
            }
            .canonicalized()
            .unwrap()
            .targets,
            vec![a, b]
        );
    }

    #[test]
    fn agent_ssh_host_and_user_boundaries() {
        assert!(target(&"a".repeat(63)).validate().is_ok());
        assert!(target(&"a".repeat(64)).validate().is_err());
        let host = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(61));
        assert_eq!(host.len(), 253);
        assert!(target(&host).validate().is_ok());
        assert!(target(&(host + "a")).validate().is_err());
        let mut entry = target("localhost");
        entry.user = Some("a".repeat(64));
        assert!(entry.validate().is_ok());
        entry.user = Some("a".repeat(65));
        assert!(entry.validate().is_err());
    }
}
