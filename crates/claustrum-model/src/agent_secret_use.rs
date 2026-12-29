//! Validated release inputs. None of these types format the requested target path.
use super::{SecretScope, ValidationError};
use crate::secret::SecretString;

/// How long a request for an SSH signature, for `sudo` or for a deletion waits for its answer,
/// and a card with prepared permissions.
pub const SECRET_PENDING_LIFETIME_LIMIT_MS: i64 = 600_000;
/// How long every other request to use an API key or a site login waits.
pub const USE_SECRET_PENDING_LIFETIME_LIMIT_MS: i64 = 86_400_000;
/// How many requests may be open. Uses, SSH signatures and `sudo` count together. In fleet mode
/// a new one takes the place of the oldest that no call has asked for lately.
pub const MAX_SECRET_PENDING_PER_SCOPE: usize = 8;
pub const MAX_SECRET_PENDING_TOTAL: usize = 256;

/// Flow install cards can wait for the user's phone approval for up to a day.
pub const FLOW_SECRET_PENDING_LIFETIME_LIMIT_MS: i64 = 86_400_000;
/// All sixteen secrets on one flow install card must fit in its pending pool.
pub const MAX_FLOW_SECRET_PENDING_PER_INSTALL: usize = 16;
/// Bound pending flow approvals without consuming the live-agent request pool.
pub const MAX_FLOW_SECRET_PENDING_TOTAL: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SecretSender {
    Aft,
    Cerebellum,
    Basal,
}
impl SecretSender {
    pub fn actor(self) -> &'static str {
        match self {
            Self::Aft => "reserved:aft",
            Self::Cerebellum => "reserved:cerebellum",
            Self::Basal => "reserved:basal",
        }
    }
    pub fn admits(self, scope: &SecretScope) -> bool {
        matches!(
            (self, scope),
            (Self::Aft, SecretScope::ApiKey { .. })
                | (Self::Aft, SecretScope::ApiKeyRules { .. })
                | (Self::Aft, SecretScope::LocalProgram { .. })
                | (Self::Cerebellum, SecretScope::SiteLogin { .. })
                | (Self::Cerebellum, SecretScope::SiteLoginOrigins { .. })
                | (
                    Self::Basal,
                    SecretScope::ApiKey { .. }
                        | SecretScope::ApiKeyRules { .. }
                        | SecretScope::SiteLogin { .. }
                        | SecretScope::SiteLoginOrigins { .. }
                )
        )
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct AskingScope {
    pub owner: String,
    pub kind: String,
    pub scope_ref: String,
    pub epoch: u64,
}

/// The module's `secret_use::serve` derives scope and parent only from a decoded
/// `subc_protocol::scope::ScopeStamp`, never from separate caller parameters.
pub struct SecretUse {
    pub name: String,
    pub sender: SecretSender,
    pub scope: AskingScope,
    pub worker_parent: Option<AskingScope>,
    pub coverage: String,
    pub agent_id: Option<String>,
    pub target: UseTarget,
}

/// A web request without a secret name. The store resolves coverage inside the
/// grant transaction before constructing a named call, so grants and cards always
/// refer to an actual secret.
pub struct SecretUseByTarget {
    pub sender: SecretSender,
    pub scope: AskingScope,
    pub worker_parent: Option<AskingScope>,
    pub coverage: String,
    pub agent_id: Option<String>,
    pub target: UseTarget,
}

impl SecretUseByTarget {
    pub fn with_name(&self, name: String) -> SecretUse {
        SecretUse {
            name,
            sender: self.sender,
            scope: self.scope.clone(),
            worker_parent: self.worker_parent.clone(),
            coverage: self.coverage.clone(),
            agent_id: self.agent_id.clone(),
            target: self.target.clone(),
        }
    }
}

/// The route derives scope, parent and agent attribution from the decoded
/// `subc_protocol::scope::ScopeStamp` and parses userauth before calling the store.
/// The key field names an enrolled signing credential; it never contains a private
/// key or a password.
pub struct SecretSshSign {
    pub key: String,
    pub sender: SecretSender,
    pub scope: AskingScope,
    pub worker_parent: Option<AskingScope>,
    pub coverage: String,
    pub agent_id: Option<String>,
    pub local_use: super::LocalUse,
    pub data: super::SshUserauth,
}
impl SecretSshSign {
    pub fn as_secret_use(&self) -> SecretUse {
        SecretUse {
            name: self.key.clone(),
            sender: self.sender,
            scope: self.scope.clone(),
            worker_parent: self.worker_parent.clone(),
            coverage: self.coverage.clone(),
            agent_id: self.agent_id.clone(),
            target: UseTarget::LocalProgram(self.local_use.clone()),
        }
    }
}

/// Install-time approval inputs, separate from agent session scopes.
pub struct SecretFlowApproval {
    pub name: String,
    pub flow: super::FlowIdentity,
    pub target: UseTarget,
    pub methods: Option<Vec<String>>,
}

/// `credentials-module` must derive this identity from the decoded
/// `subc_protocol::scope::ScopeStamp.attributes`: `flow_id`, `flow_version`,
/// `flow_code_hash`, and `flow_install_id`, never from separate caller parameters.
pub struct SecretFlowUse {
    pub name: String,
    pub flow: super::FlowIdentity,
    pub target: UseTarget,
    pub method: Option<String>,
}

pub fn validate_flow_methods(
    target: &UseTarget,
    methods: Option<&[String]>,
) -> Result<Option<Vec<String>>, ValidationError> {
    match (target, methods) {
        (UseTarget::ApiKey { .. }, Some(methods)) => super::sorted_flow_methods(methods).map(Some),
        (UseTarget::SiteLogin { .. }, None) => Ok(None),
        (UseTarget::ApiKey { .. }, None)
        | (UseTarget::SiteLogin { .. }, Some(_))
        | (UseTarget::LocalProgram(_), _) => Err(ValidationError::InvalidParams),
    }
}

#[derive(Clone)]
pub enum UseTarget {
    LocalProgram(super::LocalUse),
    ApiKey {
        scheme: String,
        host: String,
        port: u16,
        path: String,
        query: Option<SecretString>,
    },
    SiteLogin {
        origin: String,
    },
}

impl UseTarget {
    pub fn sudo_start_id(&self) -> Option<&str> {
        match self {
            Self::LocalProgram(local) => local.sudo_start_id(),
            Self::ApiKey { .. } | Self::SiteLogin { .. } => None,
        }
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::LocalProgram(_) => Ok(()),
            Self::ApiKey {
                scheme,
                host,
                path,
                query,
                ..
            } => {
                if scheme.is_empty()
                    || !scheme.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b"+-.".contains(&b)
                    })
                {
                    return Err(ValidationError::InvalidParams);
                }
                super::validate_host(host)?;
                super::validate_path(path)?;
                if let Some(query) = query {
                    super::validate_target_query(query.expose())?;
                }
                Ok(())
            }
            Self::SiteLogin { origin } => origin_parts(origin).map(|_| ()),
        }
    }

    /// The host, if it is an IP address.
    pub fn address(&self) -> Option<&str> {
        match self {
            Self::ApiKey { host, .. } => {
                Some(host.as_str()).filter(|host| host.parse::<std::net::IpAddr>().is_ok())
            }
            Self::SiteLogin { .. } | Self::LocalProgram(_) => None,
        }
    }

    pub fn matches(&self, scope: &SecretScope) -> bool {
        use secret_rules::scope::UseTarget as RuleTarget;
        let normalized_origin;
        let target = match self {
            Self::LocalProgram(local) => return local.matches_scope(scope),
            Self::ApiKey {
                scheme,
                host,
                port,
                path,
                ..
            } => RuleTarget::ApiKey {
                scheme,
                host,
                port: *port,
                path,
            },
            Self::SiteLogin { origin } => {
                let Ok((scheme, host, port)) = origin_parts(origin) else {
                    return false;
                };
                // Site-login targets accept numeric ports, including leading zeros or `+`.
                normalized_origin = format!("{scheme}://{host}:{port}");
                RuleTarget::SiteLogin {
                    origin: &normalized_origin,
                }
            }
        };
        // Stored secrets remain usable when the Public Suffix List changes.
        scope
            .stored_rules()
            .is_ok_and(|scope| scope.matches(target))
    }
}

fn origin_parts(origin: &str) -> Result<(&str, &str, u16), ValidationError> {
    let (scheme, authority) = origin
        .split_once("://")
        .ok_or(ValidationError::InvalidParams)?;
    if scheme.is_empty() || !scheme.bytes().all(|b| b.is_ascii_lowercase()) {
        return Err(ValidationError::InvalidParams);
    }
    let (host, port) = if let Some((host, port)) = authority.split_once(':') {
        (
            host,
            port.parse::<u16>()
                .map_err(|_| ValidationError::InvalidParams)?,
        )
    } else {
        (authority, if scheme == "https" { 443 } else { 80 })
    };
    // A login origin names a host, never an IP address.
    super::canonical_origin(&format!("https://{host}"))?;
    Ok((scheme, host, port))
}

/// Canonical ULID encoding with a cryptographically random 80-bit suffix.
pub fn request_id(now_ms: i64) -> Result<String, ValidationError> {
    let time = u64::try_from(now_ms).map_err(|_| ValidationError::InvalidParams)?;
    if time >= 1 << 48 {
        return Err(ValidationError::InvalidParams);
    }
    let mut random = [0u8; 10];
    getrandom::getrandom(&mut random).map_err(|_| ValidationError::InvalidParams)?;
    let mut value = u128::from(time) << 80;
    for (i, b) in random.iter().enumerate() {
        value |= u128::from(*b) << (8 * (9 - i));
    }
    let alphabet = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut text = [b'0'; 26];
    for c in text.iter_mut().rev() {
        *c = alphabet[(value & 31) as usize];
        value >>= 5;
    }
    String::from_utf8(text.to_vec()).map_err(|_| ValidationError::InvalidParams)
}
