//! Agent-secret storage formats, separate from the credential record vocabulary.
use crate::{envelope, key::MasterKey, secret::Secret, RecordBinding};
use sha2::{Digest, Sha256};

pub const DEPOSIT_KEY_ID: &str = "kem:secret-deposit:1";
pub const DEPOSIT_KEY_PREFIX: &str = "kem:secret-deposit:";
pub const DEPOSIT_INFO: &[u8] = b"cortexkit/claustrum/secret-deposit/v1";
pub const DEPOSIT_AAD_TAG: &[u8] = b"ck-secret-deposit-aad/v1";
pub const DEPOSIT_AAD_V2_TAG: &[u8] = b"ck-secret-deposit-aad/v2";
pub const DEPOSIT_PLAINTEXT_TAG: &[u8] = b"ck-secret-deposit-plaintext/v1";
pub const SEALED_BODY_TAG: &[u8] = b"ck-secret-sealed-body/v1";
pub const SEALED_BODY_V2_TAG: &[u8] = b"ck-secret-sealed-body/v2";
pub const USE_STATEMENT_TAG: &[u8] = b"ck-secret-use-statement/v1";
pub const USE_STATEMENT_V2_TAG: &[u8] = b"ck-secret-use-statement/v2";
pub const USE_STATEMENT_V3_TAG: &[u8] = b"ck-secret-use-statement/v3";
pub const FLOW_STATEMENT_TAG: &[u8] = b"ck-secret-flow-statement/v1";
pub const FLOW_STATEMENT_V2_TAG: &[u8] = b"ck-secret-flow-statement/v2";
pub const FLOW_STATEMENT_V3_TAG: &[u8] = b"ck-secret-flow-statement/v3";
pub const DELETE_STATEMENT_TAG: &[u8] = b"ck-secret-delete-statement/v1";
pub const SYNC_DELETE_STATEMENT_TAG: &str = "ck-secret-delete-statement/v2";
/// Fixed text for `statement_outdated`, shared by every surface that returns the code.
pub const STATEMENT_OUTDATED_MESSAGE: &str =
    "This change predates reviewed sync sets and cannot change a synced name. Nothing changed; update the app and review the name again.";
/// Fixed text for `secret_port_unsupported`, as the command line shows it.
pub const SECRET_PORT_UNSUPPORTED_MESSAGE: &str =
    "Approvals on this computer can't show a port yet. Update CortexKit, then try again. Nothing was saved.";
pub const USE_ENVELOPE_TAG: &[u8] = b"ck-secret-use-envelope/v1";
pub const MAX_SECRET_NAME_BYTES: usize = 64;
/// The port of a rule that names none.
pub const DEFAULT_SECRET_PORT: u16 = secret_rules::scope::DEFAULT_PORT;
/// Declared by whoever can read a rule that names a port or an IP address.
pub const PORT_RULE_CAPABILITY: &str = "secret-rule-port/v1";
pub const SECRET_RECORD_VERSION: u64 = 1;

#[path = "agent_secret_totp.rs"]
mod totp;
#[path = "agent_secret_validation.rs"]
mod validation;
pub use totp::totp;
#[path = "agent_secret_use.rs"]
mod use_types;
pub use use_types::*;
pub use validation::*;
#[path = "agent_secret_approval.rs"]
mod approval;
pub use approval::*;
#[path = "agent_secret_approval_key.rs"]
mod approval_key;
pub use approval_key::*;
#[path = "agent_secret_credential_flow.rs"]
mod credential_flow;
pub use crate::agent_secret_delete::*;
pub use credential_flow::*;

/// What a person reads when they change a synced name that a newer vault changed.
pub const SYNC_UPDATE_NEEDED_MESSAGE: &str = "This key was changed by a newer CortexKit on another of your computers. Update CortexKit here first.";

/// Stable refusal vocabulary shared by the phone transport and its store transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretError {
    InvalidParams,
    LimitExceeded,
    UnusableKey(UnusableKeyReason),
    NotFound,
    /// A newer vault on another computer changed the secret in a way that this one can't
    /// read. Nothing changed; this computer must be updated first.
    SyncUpdateNeeded,
    SyncConflictUnresolved,
    /// A delete statement in the form that predates reviewed sync sets named a
    /// synced secret. Nothing changed; the app must be updated to review the set.
    StatementOutdated,
    Ambiguous,
    PairingUnavailable,
    PhoneNotAttested,
    PhoneNotRegistered,
    PhoneKeyConflict,
    ApprovalKeyUnproven,
    DepositConflict,
    NameExists,
    SecretSetupIncomplete,
    SecretMultiHostDisabled,
    /// Approvals on this computer can't show a rule that names a port or an IP address.
    SecretPortUnsupported,
    SecretBasicAuthDisabled,
    SecretLocalProgramsDisabled,
    ApprovalInvalid,
    Expired,
    AlreadyDecided,
    PendingLimit,
    GrantRevocationsPending,
    StoreError,
}

impl SecretError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidParams => "invalid_params",
            Self::LimitExceeded => "limit_exceeded",
            Self::UnusableKey(_) => "secret_key_unusable",
            Self::NotFound => "not_found",
            Self::SyncUpdateNeeded => "sync_update_needed",
            Self::SyncConflictUnresolved => "sync_conflict_unresolved",
            Self::StatementOutdated => "statement_outdated",
            Self::Ambiguous => "ambiguous",
            Self::PairingUnavailable => "pairing_unavailable",
            Self::PhoneNotAttested => "phone_not_attested",
            Self::PhoneNotRegistered => "phone_not_registered",
            Self::PhoneKeyConflict => "phone_key_conflict",
            Self::ApprovalKeyUnproven => "approval_key_unproven",
            Self::DepositConflict => "deposit_conflict",
            Self::NameExists => "name_exists",
            Self::SecretSetupIncomplete => "secret_setup_incomplete",
            Self::SecretMultiHostDisabled => "secret_multi_host_disabled",
            Self::SecretPortUnsupported => "secret_port_unsupported",
            Self::SecretBasicAuthDisabled => "secret_basic_auth_disabled",
            Self::SecretLocalProgramsDisabled => "secret_local_programs_disabled",
            Self::ApprovalInvalid => "approval_invalid",
            Self::Expired => "expired",
            Self::AlreadyDecided => "already_decided",
            Self::PendingLimit => "pending_limit",
            Self::GrantRevocationsPending => "grant_revocations_pending",
            Self::StoreError => "store_error",
        }
    }

    pub const fn class(self) -> &'static str {
        match self {
            Self::LimitExceeded => "context_overflow",
            Self::PairingUnavailable
            | Self::PendingLimit
            | Self::GrantRevocationsPending
            | Self::StoreError => "transient",
            _ => "permanent",
        }
    }

    pub fn body(self) -> serde_json::Value {
        if let Self::UnusableKey(reason) = self {
            let mut error = serde_json::json!({"code":self.code(),"class":self.class(),
                "reason":reason.as_str()});
            if let Some(min_length) = reason.min_length() {
                error["min_length"] = serde_json::json!(min_length);
            }
            return serde_json::json!({"error":error});
        }
        if self == Self::StatementOutdated {
            return serde_json::json!({"error":{"code":self.code(),"class":self.class(),
                "message":STATEMENT_OUTDATED_MESSAGE}});
        }
        if self == Self::SyncUpdateNeeded {
            return serde_json::json!({"error":{"code":self.code(),"class":self.class(),
                "message":SYNC_UPDATE_NEEDED_MESSAGE}});
        }
        serde_json::json!({"error":{"code":self.code(),"class":self.class()}})
    }
}

/// A new service key cannot be used. The reason carries no material or supplied length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnusableKeyReason {
    TooShort,
    PlaceholderText,
    UnsendableCharacter,
}

impl UnusableKeyReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TooShort => "too_short",
            Self::PlaceholderText => "placeholder_text",
            Self::UnsendableCharacter => "unsendable_character",
        }
    }

    pub const fn min_length(self) -> Option<usize> {
        match self {
            Self::TooShort => Some(secret_rules::material::MIN_KEY_LEN),
            Self::PlaceholderText | Self::UnsendableCharacter => None,
        }
    }
}

/// Why an agent's use was refused, in words its sender may repeat to a person. Only the two
/// agent senders are told, because they already know the name and target they asked for;
/// every other caller keeps the bare refusal. All but the last explain a `not_found`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UseRefusalReason {
    /// The sender can use no saved secret with that name. A secret of a kind the sender
    /// never receives and an unreadable record answer the same, so the sender does not
    /// learn that either exists.
    UnknownName,
    /// The sender may receive the secret, but its approved destination does not cover
    /// the target.
    OtherDestination,
    /// The stamp maps to no asking scope, or names no agent where the vault needs one.
    NoFonso,
    /// The use has no permission here, and this computer was removed from the person's
    /// account. No card asks for one: a lasting answer would not count on this computer.
    ComputerRemoved,
    /// `pending_limit` because the person has just declined this agent and secret, not
    /// because too many requests are open.
    Declined,
}

impl UseRefusalReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownName => "unknown_name",
            Self::OtherDestination => "other_destination",
            Self::NoFonso => "no_fonso",
            Self::ComputerRemoved => "computer_removed",
            Self::Declined => "declined",
        }
    }
}

/// A refused agent `secret.use`. `reason` stays outside [`SecretError`] so that a caller
/// must choose to send it: `error.body()` alone is the reply every other path gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecretUseRefusal {
    pub error: SecretError,
    /// Present only when `error` is [`SecretError::NotFound`], or [`SecretError::PendingLimit`]
    /// after a decline.
    pub reason: Option<UseRefusalReason>,
}

impl SecretUseRefusal {
    pub const fn not_found(reason: UseRefusalReason) -> Self {
        Self {
            error: SecretError::NotFound,
            reason: Some(reason),
        }
    }

    /// No new card is filed so soon after the person declined one.
    pub const fn declined() -> Self {
        Self {
            error: SecretError::PendingLimit,
            reason: Some(UseRefusalReason::Declined),
        }
    }
}

impl From<SecretError> for SecretUseRefusal {
    fn from(error: SecretError) -> Self {
        Self {
            error,
            reason: None,
        }
    }
}

impl From<ValidationError> for SecretError {
    fn from(value: ValidationError) -> Self {
        match value {
            ValidationError::InvalidParams => Self::InvalidParams,
            ValidationError::LimitExceeded => Self::LimitExceeded,
        }
    }
}

/// Reserved deposit-key namespace. The suffix may not contain `|`, because a secret name
/// cannot either: that keeps `kem:secret-deposit:|` out of this predicate and out of the
/// `secret|<name>` target form the operator delete uses, so the two namespaces stay
/// disjoint and an operator delete can never address the vault's own deposit key.
pub fn is_deposit_key(id: &str) -> bool {
    id.starts_with(DEPOSIT_KEY_PREFIX) && !id.contains('|')
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidationError {
    InvalidParams,
    LimitExceeded,
}

impl ValidationError {
    pub fn wire_code(self) -> &'static str {
        match self {
            Self::InvalidParams => "invalid_params",
            Self::LimitExceeded => "limit_exceeded",
        }
    }
}

pub fn validate_name(name: &str) -> Result<(), ValidationError> {
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b))
    {
        return Err(ValidationError::InvalidParams);
    }
    if bytes.len() > MAX_SECRET_NAME_BYTES {
        return Err(ValidationError::LimitExceeded);
    }
    Ok(())
}

/// Release-governing metadata. A website API key always has a location.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretScope {
    ApiKey {
        host: String,
        path_prefix: Option<String>,
        location: String,
    },
    SiteLogin {
        origin: String,
    },
    /// Two or more rules, one wildcard rule, or one exact rule that names a port. The
    /// last is shown and signed as a flat rule, but stored and sealed like the others,
    /// because the flat columns and the v1 byte forms have no place for a port.
    ApiKeyRules {
        rules: Vec<SecretRule>,
        location: String,
    },
    /// An API key with no website destination or location.
    ProgramsOnly,
    SiteLoginOrigins {
        origins: Vec<String>,
    },
    LocalProgram {
        program: LocalProgram,
        r#use: LocalProgramUse,
        targets: Vec<LocalProgramTarget>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalProgram {
    Sudo,
}

impl LocalProgram {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sudo => "sudo",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalProgramUse {
    SudoPassword,
}

impl LocalProgramUse {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SudoPassword => "sudo_password",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum LocalProgramTarget {
    Sudo { user: String },
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRule {
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Absent means 443, which is never written out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

impl SecretRule {
    /// Hosts sort first, then prefixes, then ports, as the shared rules sort them.
    fn order(&self) -> (&str, &str, u16) {
        (
            &self.host,
            self.path_prefix.as_deref().unwrap_or(""),
            self.port.unwrap_or(DEFAULT_SECRET_PORT),
        )
    }

    /// The rule as a person reads it.
    pub fn shown(&self) -> String {
        shown_address(&self.host, self.port, self.path_prefix.as_deref())
    }
}

/// A rule's address as a person reads it: the port only when it isn't 443, and an IPv6
/// address in brackets. Data carries the address without brackets.
pub fn shown_address(host: &str, port: Option<u16>, path_prefix: Option<&str>) -> String {
    let path_prefix = path_prefix.unwrap_or("");
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    match port {
        Some(port) if port != DEFAULT_SECRET_PORT => format!("{host}:{port}{path_prefix}"),
        _ => format!("{host}{path_prefix}"),
    }
}

/// The permission list's text for a secret whose address isn't allowed any more.
pub fn refused_address_label(name: &str) -> String {
    format!("use {name} on an address that isn't allowed any more")
}

fn is_address(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok()
}

/// "a", "a and b" or "a, b and c", as the permission cards list websites.
pub fn joined_with_and<S: AsRef<str>>(items: &[S]) -> String {
    let items: Vec<&str> = items.iter().map(AsRef::as_ref).collect();
    match items.split_last() {
        Some((last, [])) => (*last).to_owned(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
        None => String::new(),
    }
}

/// The words of a permission that also covers pressing a website's sign-in button, on the pages
/// that list permissions. One that covers only the use of the login says "fill" there.
pub fn sign_in_label(name: &str, sites: &[String]) -> String {
    format!("sign in to {} with {name}", joined_with_and(sites))
}

impl SecretScope {
    pub fn is_basic_auth(&self) -> bool {
        matches!(self, Self::ApiKey { location, .. } | Self::ApiKeyRules { location, .. }
            if location.starts_with("authorization_basic:"))
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::ApiKey { .. } | Self::ApiKeyRules { .. } | Self::ProgramsOnly => "agent_api_key",
            Self::SiteLogin { .. } | Self::SiteLoginOrigins { .. } => "site_login",
            Self::LocalProgram { .. } => "local_program",
        }
    }

    pub fn is_site_login(&self) -> bool {
        matches!(self, Self::SiteLogin { .. } | Self::SiteLoginOrigins { .. })
    }

    /// The websites of a saved login; empty for any other secret.
    pub fn sites(&self) -> &[String] {
        match self {
            Self::SiteLogin { origin } => std::slice::from_ref(origin),
            Self::SiteLoginOrigins { origins } => origins,
            _ => &[],
        }
    }

    /// Whether the scope is stored in `scope_json` and framed in the v2 byte forms. That
    /// includes one exact rule with a port; [`Self::is_flat`] tells how it is shown.
    pub fn is_extended(&self) -> bool {
        matches!(
            self,
            Self::ApiKeyRules { .. }
                | Self::ProgramsOnly
                | Self::SiteLoginOrigins { .. }
                | Self::LocalProgram { .. }
        )
    }

    /// The single exact rule with a port, if the scope is one.
    fn single_port_rule(&self) -> Option<&SecretRule> {
        match self {
            Self::ApiKeyRules { rules, .. } => match rules.as_slice() {
                [rule] if rule.port.is_some() && !rule.host.starts_with("*.") => Some(rule),
                _ => None,
            },
            _ => None,
        }
    }

    /// Whether the scope is one exact host or one origin. Such a scope is listed, signed
    /// and synced with its members side by side, under the statement tags for one host,
    /// and doesn't need the setting for several hosts.
    pub fn is_flat(&self) -> bool {
        !self.is_extended() || self.single_port_rule().is_some()
    }

    /// Every host of an API key with its port, 443 when the rule names none.
    fn hosts(&self) -> Vec<(&str, u16)> {
        match self {
            Self::ApiKey { host, .. } => vec![(host, DEFAULT_SECRET_PORT)],
            Self::ApiKeyRules { rules, .. } => rules
                .iter()
                .map(|rule| (rule.host.as_str(), rule.port.unwrap_or(DEFAULT_SECRET_PORT)))
                .collect(),
            Self::ProgramsOnly
            | Self::SiteLogin { .. }
            | Self::SiteLoginOrigins { .. }
            | Self::LocalProgram { .. } => Vec::new(),
        }
    }

    /// Whether a rule names a port or an IP address. Only readers that declare
    /// [`PORT_RULE_CAPABILITY`] can show or check such a rule.
    pub fn names_port_or_address(&self) -> bool {
        self.hosts()
            .iter()
            .any(|(host, port)| *port != DEFAULT_SECRET_PORT || is_address(host))
    }

    /// This scope as an automation may get it. An automation names a host and a path and
    /// always means port 443, and its card shows only what it named. So rules with a port
    /// are left out, and so is every IP address other than `address`, the one it asked for.
    /// `None` means that nothing is left.
    pub fn for_automation(&self, address: Option<&str>) -> Option<Self> {
        let allowed = |host: &str| !is_address(host) || Some(host) == address;
        match self {
            Self::ApiKey { host, .. } => allowed(host).then(|| self.clone()),
            Self::ProgramsOnly => None,
            Self::ApiKeyRules { rules, location } => {
                let rules: Vec<_> = rules
                    .iter()
                    .filter(|rule| rule.port.is_none() && allowed(&rule.host))
                    .cloned()
                    .collect();
                let location = location.clone();
                match rules.as_slice() {
                    [] => None,
                    [rule] if !rule.host.starts_with("*.") => Some(Self::ApiKey {
                        host: rule.host.clone(),
                        path_prefix: rule.path_prefix.clone(),
                        location,
                    }),
                    _ => Some(Self::ApiKeyRules { rules, location }),
                }
            }
            Self::SiteLogin { .. } | Self::SiteLoginOrigins { .. } | Self::LocalProgram { .. } => {
                Some(self.clone())
            }
        }
    }

    /// [`Self::for_automation`] where the vault doesn't record which address an approval
    /// showed. An IP address then counts only if it is the key's one host on port 443:
    /// every approval of such a key has shown it.
    pub fn for_unrecorded_automation(&self) -> Option<Self> {
        let hosts: std::collections::BTreeSet<_> = self
            .hosts()
            .into_iter()
            .filter_map(|(host, port)| (port == DEFAULT_SECRET_PORT).then_some(host))
            .collect();
        let only = (hosts.len() == 1).then(|| hosts.first().copied()).flatten();
        self.for_automation(only)
    }

    /// The first IP address among the scope's hosts. A scope from [`Self::for_automation`]
    /// has at most one.
    pub fn address(&self) -> Option<&str> {
        self.hosts()
            .into_iter()
            .find_map(|(host, _)| is_address(host).then_some(host))
    }

    fn encode_fields(&self, out: &mut Vec<u8>) -> Result<(), ValidationError> {
        match self {
            Self::ApiKey {
                host,
                path_prefix,
                location,
            } => {
                if location.is_empty() {
                    return Err(ValidationError::InvalidParams);
                }
                push_field(out, host.as_bytes());
                push_field(out, path_prefix.as_deref().unwrap_or("").as_bytes());
                push_field(out, location.as_bytes());
            }
            Self::SiteLogin { origin } => push_field(out, origin.as_bytes()),
            Self::ProgramsOnly => push_field(out, b"0"),
            Self::ApiKeyRules { rules, location } => {
                if location.is_empty() {
                    return Err(ValidationError::InvalidParams);
                }
                push_field(out, rules.len().to_string().as_bytes());
                for rule in rules {
                    push_field(out, rule.host.as_bytes());
                    push_field(out, rule.path_prefix.as_deref().unwrap_or("").as_bytes());
                    // Only a rule with a port has this third field, so rules without one
                    // keep their bytes. The sequence stays unambiguous: the rule count
                    // comes first, a host made only of digits is refused, and a location
                    // is never only digits.
                    if let Some(port) = rule.port {
                        push_field(out, port.to_string().as_bytes());
                    }
                }
                push_field(out, location.as_bytes());
            }
            Self::SiteLoginOrigins { origins } => {
                push_field(out, origins.len().to_string().as_bytes());
                for origin in origins {
                    push_field(out, origin.as_bytes());
                }
            }
            Self::LocalProgram {
                program,
                r#use,
                targets,
            } => {
                push_field(out, program.as_str().as_bytes());
                push_field(out, r#use.as_str().as_bytes());
                push_field(out, targets.len().to_string().as_bytes());
                for target in targets {
                    match target {
                        LocalProgramTarget::Sudo { user } => push_field(out, user.as_bytes()),
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretMaterial {
    ApiKey(Secret<Vec<u8>>),
    LocalProgram(Secret<String>),
    SiteLogin {
        username: Secret<String>,
        password: Secret<String>,
        otpauth: Option<Secret<String>>,
    },
}

impl SecretMaterial {
    fn encode_fields(&self, out: &mut Vec<u8>) {
        match self {
            Self::ApiKey(key) => push_field(out, key.expose()),
            Self::LocalProgram(value) => push_field(out, value.expose().as_bytes()),
            Self::SiteLogin {
                username,
                password,
                otpauth,
            } => {
                push_field(out, username.expose().as_bytes());
                push_field(out, password.expose().as_bytes());
                push_field(
                    out,
                    otpauth
                        .as_ref()
                        .map(|s| s.expose().as_bytes())
                        .unwrap_or(b""),
                );
            }
        }
    }

    fn matches(&self, scope: &SecretScope) -> bool {
        matches!(
            (self, scope),
            (Self::ApiKey(_), SecretScope::ApiKey { .. })
                | (Self::ApiKey(_), SecretScope::ApiKeyRules { .. })
                | (Self::ApiKey(_), SecretScope::ProgramsOnly)
                | (Self::SiteLogin { .. }, SecretScope::SiteLogin { .. })
                | (Self::SiteLogin { .. }, SecretScope::SiteLoginOrigins { .. })
                | (Self::LocalProgram(_), SecretScope::LocalProgram { .. })
        )
    }
}

pub fn push_field(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&(field.len() as u64).to_le_bytes());
    out.extend_from_slice(field);
}

pub fn deposit_aad(
    deposit_id: &str,
    member_id: &str,
    name: &str,
    scope: &SecretScope,
) -> Result<Vec<u8>, ValidationError> {
    validate_name(name)?;
    let mut out = Vec::new();
    for field in [
        if scope.is_extended() {
            DEPOSIT_AAD_V2_TAG
        } else {
            DEPOSIT_AAD_TAG
        },
        deposit_id.as_bytes(),
        member_id.as_bytes(),
        name.as_bytes(),
        scope.kind().as_bytes(),
    ] {
        push_field(&mut out, field);
    }
    scope.encode_fields(&mut out)?;
    Ok(out)
}

/// Bind a replacement to the same deposit fields as creation and to the reviewed row.
/// The caller supplies reviewed items in ascending order of item ID.
pub fn deposit_replace_aad<'a>(
    deposit_id: &str,
    member_id: &str,
    name: &str,
    scope: &SecretScope,
    incarnation: &str,
    revision: u64,
    items: impl ExactSizeIterator<Item = (&'a str, u64)>,
) -> Result<Vec<u8>, ValidationError> {
    let mut out = Vec::new();
    push_field(&mut out, b"claustrum/secret-deposit-replace/v1");
    out.extend(deposit_aad(deposit_id, member_id, name, scope)?);
    push_field(&mut out, incarnation.as_bytes());
    push_field(&mut out, revision.to_string().as_bytes());
    push_field(&mut out, items.len().to_string().as_bytes());
    for (item_id, version) in items {
        push_field(&mut out, item_id.as_bytes());
        push_field(&mut out, version.to_string().as_bytes());
    }
    Ok(out)
}

pub fn deposit_plaintext(material: &SecretMaterial) -> Secret<Vec<u8>> {
    let mut out = Secret::new(Vec::new()).into_inner();
    push_field(&mut out, DEPOSIT_PLAINTEXT_TAG);
    material.encode_fields(&mut out);
    Secret::new(std::mem::take(&mut *out))
}

pub fn sealed_body(
    scope: &SecretScope,
    material: &SecretMaterial,
) -> Result<Secret<Vec<u8>>, ValidationError> {
    if !material.matches(scope) {
        return Err(ValidationError::InvalidParams);
    }
    if matches!(
        scope,
        SecretScope::LocalProgram { .. } | SecretScope::ProgramsOnly
    ) {
        validate_material_for_scope(scope, material)?;
    }
    let mut out = Secret::new(Vec::new()).into_inner();
    push_field(
        &mut out,
        if scope.is_extended() {
            SEALED_BODY_V2_TAG
        } else {
            SEALED_BODY_TAG
        },
    );
    push_field(&mut out, scope.kind().as_bytes());
    if scope.is_extended() {
        scope.canonicalized()?.encode_fields(&mut out)?;
    } else {
        scope.encode_fields(&mut out)?;
    }
    material.encode_fields(&mut out);
    Ok(Secret::new(std::mem::take(&mut *out)))
}

pub fn record_binding(
    kind: &str,
    incarnation: &str,
    name: &str,
) -> Result<String, ValidationError> {
    validate_name(name)?;
    if !matches!(kind, "agent_api_key" | "site_login" | "local_program")
        || incarnation.len() != 32
        || !incarnation
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ValidationError::InvalidParams);
    }
    Ok(format!("secret|{kind}|{incarnation}|{name}"))
}

pub fn seal(
    key: &MasterKey,
    incarnation: &str,
    name: &str,
    scope: &SecretScope,
    material: &SecretMaterial,
) -> Result<Vec<u8>, ValidationError> {
    let id = record_binding(scope.kind(), incarnation, name)?;
    let body = sealed_body(scope, material)?;
    envelope::seal(
        key,
        body.expose(),
        &RecordBinding {
            credential_id: &id,
            record_version: SECRET_RECORD_VERSION,
        },
    )
    .map_err(|_| ValidationError::InvalidParams)
}

/// Open and compare the authenticated scope before allowing any material to escape.
pub fn open(
    key: &MasterKey,
    incarnation: &str,
    name: &str,
    scope: &SecretScope,
    blob: &[u8],
) -> Result<SecretMaterial, ValidationError> {
    let id = record_binding(scope.kind(), incarnation, name)?;
    let body = envelope::open(
        key,
        blob,
        &RecordBinding {
            credential_id: &id,
            record_version: SECRET_RECORD_VERSION,
        },
    )
    .map_err(|_| ValidationError::InvalidParams)?;
    let mut reader = Fields(&body);
    reader.expect(if scope.is_extended() {
        SEALED_BODY_V2_TAG
    } else {
        SEALED_BODY_TAG
    })?;
    reader.expect(scope.kind().as_bytes())?;
    let mut expected = Vec::new();
    if scope.is_extended() {
        scope.canonicalized()?.encode_fields(&mut expected)?;
    } else {
        scope.encode_fields(&mut expected)?;
    }
    if !reader.0.starts_with(&expected) {
        return Err(ValidationError::InvalidParams);
    }
    reader.0 = &reader.0[expected.len()..];
    let material = reader.material(scope.kind())?;
    reader.end()?;
    if matches!(scope, SecretScope::ProgramsOnly) {
        validate_material_for_scope(scope, &material)?;
    }
    Ok(material)
}

pub fn decode_deposit_plaintext(
    kind: &str,
    bytes: &Secret<Vec<u8>>,
) -> Result<SecretMaterial, ValidationError> {
    let mut reader = Fields(bytes.expose());
    reader.expect(DEPOSIT_PLAINTEXT_TAG)?;
    let material = reader.material(kind)?;
    reader.end()?;
    Ok(material)
}

struct Fields<'a>(&'a [u8]);
impl<'a> Fields<'a> {
    fn next(&mut self) -> Result<&'a [u8], ValidationError> {
        let len = self.0.get(..8).ok_or(ValidationError::InvalidParams)?;
        let len = usize::try_from(u64::from_le_bytes(len.try_into().unwrap()))
            .map_err(|_| ValidationError::InvalidParams)?;
        self.0 = &self.0[8..];
        let value = self.0.get(..len).ok_or(ValidationError::InvalidParams)?;
        self.0 = &self.0[len..];
        Ok(value)
    }
    fn expect(&mut self, expected: &[u8]) -> Result<(), ValidationError> {
        if self.next()? == expected {
            Ok(())
        } else {
            Err(ValidationError::InvalidParams)
        }
    }
    fn text(&mut self) -> Result<Secret<String>, ValidationError> {
        let value =
            std::str::from_utf8(self.next()?).map_err(|_| ValidationError::InvalidParams)?;
        Ok(Secret::new(value.to_owned()))
    }
    fn material(&mut self, kind: &str) -> Result<SecretMaterial, ValidationError> {
        match kind {
            "agent_api_key" => Ok(SecretMaterial::ApiKey(Secret::new(self.next()?.to_vec()))),
            "local_program" => Ok(SecretMaterial::LocalProgram(self.text()?)),
            "site_login" => {
                let username = self.text()?;
                let password = self.text()?;
                let uri = self.text()?;
                let otpauth = if uri.expose().is_empty() {
                    None
                } else {
                    Some(uri)
                };
                Ok(SecretMaterial::SiteLogin {
                    username,
                    password,
                    otpauth,
                })
            }
            _ => Err(ValidationError::InvalidParams),
        }
    }
    fn end(self) -> Result<(), ValidationError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(ValidationError::InvalidParams)
        }
    }
}

pub fn deposit_digest(deposit_id: &str, enc: &[u8], ciphertext: &[u8], aad: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for field in [deposit_id.as_bytes(), enc, ciphertext, aad] {
        hash.update((field.len() as u64).to_le_bytes());
        hash.update(field);
    }
    hash.finalize().into()
}

#[cfg(test)]
#[path = "agent_secret_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "agent_secret_extended_tests.rs"]
mod extended_tests;

#[cfg(test)]
#[path = "agent_secret_ports_tests.rs"]
mod ports_tests;

#[cfg(test)]
#[path = "agent_secret_program_only_tests.rs"]
mod program_only_tests;
