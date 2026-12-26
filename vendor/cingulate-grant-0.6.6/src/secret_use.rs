//! Filing checks for the signed scopes that approving apps display.

use secret_rules::scope::{canonical_origin, SecretScope, MAX_ORIGINS, MAX_RULES};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};

wire_enum!(SecretKind {
    AgentApiKey => "agent_api_key",
    SiteLogin => "site_login",
    LocalProgram => "local_program",
});

/// The action of a saved login's row that also covers pressing the sign-in button. It
/// stands in the place of `use`, so a permission for the login alone never grows into it.
pub(crate) const SIGN_IN: &str = "sign_in";

/// A secret's signed use scope. It contains no secret material.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SecretDestination {
    pub kind: SecretKind,
    pub r#use: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
}

/// One place where an API key may be sent, as signed payloads and vault
/// statements write it.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StatementRule {
    /// A host name, or an IP address (IPv6 without brackets).
    pub host: String,
    pub path_prefix: String,
    /// `None` means 443. A rule never writes 443, so that every rule has exactly
    /// one signed form.
    #[serde(
        default,
        deserialize_with = "present_port",
        skip_serializing_if = "Option::is_none"
    )]
    pub port: Option<u16>,
}

/// Reads a `port` member that is there. A written `null` is refused: a rule
/// without a port leaves the member out.
fn present_port<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u16>, D::Error> {
    u16::deserialize(deserializer).map(Some)
}

/// A vault statement diagnostic and its exact path relative to the use object.
pub struct UseRefusal {
    pub field: String,
    pub message: &'static str,
}

impl UseRefusal {
    fn new(field: impl Into<String>, message: &'static str) -> Self {
        Self {
            field: field.into(),
            message,
        }
    }
}

// These three constants must match the vault's location grammar.
const BASIC_USER_MAX_BYTES: usize = 128;
const BASIC_USER_PUNCTUATION: &[u8] = b"._@+-";
const POINTER_MIN_BYTE: u8 = 0x21;

// The vault's secret statements accept Basic auth locations and check each
// location's parameter, so this check follows the vault's grammar. The
// location parser in the `aft-secret-rules` crate reads only wire tokens: it
// knows no Basic auth and leaves the parameters unchecked.
fn location(value: &str) -> Result<(), &'static str> {
    if value == "authorization_bearer" {
        return Ok(());
    }
    match value.split_once(':') {
        Some(("header", name)) => {
            if !(1..=64).contains(&name.len())
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            {
                return Err("use.location header name must be a 1–64 byte HTTP token");
            }
            if ["host", "cookie", "content-length", "authorization"]
                .iter()
                .any(|reserved| name.eq_ignore_ascii_case(reserved))
            {
                return Err("use.location must not name a reserved header (Host, Cookie, Content-Length or Authorization)");
            }
        }
        Some(("query", name)) => {
            if !ascii_name(name, 64, b"._-") {
                return Err("use.location query name must be 1–64 bytes of A-Za-z0-9._-");
            }
        }
        Some(("json_pointer", pointer)) => {
            if !pointer.starts_with('/') || pointer.len() > 256 {
                return Err("use.location JSON pointer must start with / and be at most 256 bytes");
            }
            if !pointer.bytes().all(|b| (POINTER_MIN_BYTE..=0x7e).contains(&b)) {
                return Err("use.location JSON pointer contains a disallowed byte");
            }
            let mut bytes = pointer.bytes();
            while let Some(b) = bytes.next() {
                if b == b'~' && !matches!(bytes.next(), Some(b'0' | b'1')) {
                    return Err("use.location JSON pointer must escape ~ as ~0 or ~1");
                }
            }
        }
        Some(("authorization_basic", user)) => {
            if !ascii_name(user, BASIC_USER_MAX_BYTES, BASIC_USER_PUNCTUATION) {
                return Err("use.location Basic user has an invalid length or character");
            }
        }
        _ => return Err("use.location must be authorization_bearer, header:, query:, json_pointer: or authorization_basic:"),
    }
    Ok(())
}

fn ascii_name(value: &str, max: usize, punctuation: &[u8]) -> bool {
    (1..=max).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || punctuation.contains(&b))
}

const FLAT_PORT: &str =
    "use.port must be a whole number from 1 to 65535 and must be left out when it is 443";
const RULES_PORT: &str =
    "use.rules port must be a whole number from 1 to 65535 and must be left out when it is 443";

/// Check the form of a use that names one host directly.
pub fn flat_api_key(rule: &StatementRule, key_location: &str) -> Result<(), UseRefusal> {
    check_rule(rule, None)?;
    location(key_location).map_err(|message| UseRefusal::new("location", message))
}

fn check_rule(rule: &StatementRule, index: Option<usize>) -> Result<(), UseRefusal> {
    let accepted = |path_prefix: &str, port: Option<u16>| {
        let rule = StatementRule {
            host: rule.host.clone(),
            path_prefix: path_prefix.into(),
            port,
        };
        // A single extended rule requires a wildcard. An exact host uses
        // the flat form, whose checks of each member are the same.
        let fields = if index.is_some() && rule.host.starts_with("*.") {
            json!({"rules":[rule]})
        } else {
            json!(rule)
        };
        SecretScope::decode_stored("agent_api_key", &fields).is_ok()
    };
    if accepted(&rule.path_prefix, rule.port) {
        return Ok(());
    }
    // `aft-secret-rules` returns one refusal for the whole rule. Checking the
    // host again without a prefix and a port, and then the prefix without a
    // port, tells which member failed without restating the crate's rules here:
    // it accepts a rule that has neither whenever the host itself is allowed.
    if !accepted("", None) {
        Err(match index {
            Some(i) => UseRefusal::new(format!("rules[{i}].host"), "use.rules host must be nonempty and may use * only as one leading *. with a nonempty suffix"),
            None => UseRefusal::new("host", "use.host must be nonempty and contain no wildcard"),
        })
    } else if !accepted(&rule.path_prefix, None) {
        Err(match index {
            Some(i) => UseRefusal::new(
                format!("rules[{i}].path_prefix"),
                "use.rules path_prefix must be empty or start with /",
            ),
            None => UseRefusal::new(
                "path_prefix",
                "use.path_prefix must be empty or start with /",
            ),
        })
    } else {
        Err(match index {
            Some(i) => UseRefusal::new(format!("rules[{i}].port"), RULES_PORT),
            None => UseRefusal::new("port", FLAT_PORT),
        })
    }
}

/// Check the form of a use that names a list of rules.
pub fn extended_api_key(rules: &[StatementRule], key_location: &str) -> Result<(), UseRefusal> {
    let accepted = |rules: &[StatementRule]| {
        SecretScope::decode_stored("agent_api_key", &json!({"rules":rules})).is_ok()
    };
    if !accepted(rules) {
        if !(1..=MAX_RULES).contains(&rules.len()) {
            return Err(UseRefusal::new("rules", "use.rules must contain 1–8 rules"));
        }
        for (i, rule) in rules.iter().enumerate() {
            check_rule(rule, Some(i))?;
        }
        if rules.len() == 1 {
            return Err(UseRefusal::new(
                "rules",
                "use.rules requires a wildcard host when there is only one rule",
            ));
        }
        // Each rule is fine by itself, so the crate can refuse two neighbours
        // only for their order. Asking it keeps its order the only one.
        let i = rules.windows(2).position(|pair| !accepted(pair));
        return Err(UseRefusal::new(
            i.map_or_else(|| "rules".into(), |i| format!("rules[{}]", i + 1)),
            "use.rules must be strictly ascending by host, then path_prefix, then port",
        ));
    }
    location(key_location).map_err(|message| UseRefusal::new("location", message))
}

pub fn origin(origin: &str) -> Result<(), UseRefusal> {
    canonical_origin(origin)
        .map(|_| ())
        .map_err(|_| UseRefusal::new("origin", "use.origin must be an HTTPS origin"))
}

pub fn origins(origins: &[String]) -> Result<(), UseRefusal> {
    if SecretScope::decode_stored("site_login", &json!({"origins":origins})).is_ok() {
        return Ok(());
    }
    if !(2..=MAX_ORIGINS).contains(&origins.len()) {
        return Err(UseRefusal::new(
            "origins",
            "use.origins must contain 2–4 origins",
        ));
    }
    let mut canonical = Vec::new();
    for (i, origin) in origins.iter().enumerate() {
        canonical.push(canonical_origin(origin).map_err(|_| UseRefusal::new(format!("origins[{i}]"), "use.origins entries must start with https://, have a nonempty host and contain no wildcard"))?);
    }
    if let Some(i) = origins.windows(2).position(|pair| pair[0] >= pair[1]) {
        return Err(UseRefusal::new(
            format!("origins[{}]", i + 1),
            "use.origins must be strictly ascending as written",
        ));
    }
    let i = canonical
        .iter()
        .enumerate()
        .find(|(i, origin)| canonical[..*i].contains(origin));
    Err(UseRefusal::new(
        i.map_or_else(|| "origins".into(), |(i, _)| format!("origins[{i}]")),
        "use.origins must be distinct after removing a trailing :443",
    ))
}

pub fn valid_method(method: &str) -> bool {
    (1..=16).contains(&method.len()) && method.bytes().all(|b| b.is_ascii_uppercase())
}

pub fn methods(methods: &[String]) -> Result<(), &'static str> {
    if methods.is_empty() {
        return Err("use.methods must contain at least one method");
    }
    if methods.iter().any(|method| !valid_method(method)) {
        return Err("each use.methods entry must be 1–16 uppercase ASCII letters");
    }
    if methods.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err("use.methods must be strictly ascending");
    }
    Ok(())
}

/// What is wrong with the shape of the rules in a statement that can't be read,
/// or `None` if the problem lies elsewhere.
pub fn shape_error(statement: &Value) -> Option<&'static str> {
    // The untagged use enum's serde error cannot pinpoint a malformed rule.
    let bad_port = |rule: &Value| {
        rule.get("port")
            .is_some_and(|port| u16::deserialize(port).is_err())
    };
    if let Some(rules) = statement.pointer("/use/rules") {
        match rules.as_array() {
            None => return Some("use.rules must be an array"),
            Some(rules)
                if rules.iter().any(|rule| {
                    !rule.as_object().is_some_and(|rule| {
                        rule.keys()
                            .all(|key| matches!(key.as_str(), "host" | "path_prefix" | "port"))
                            && rule.get("host").is_some_and(Value::is_string)
                            && rule.get("path_prefix").is_some_and(Value::is_string)
                    })
                }) =>
            {
                return Some(
                    "each use.rules entry must contain host and path_prefix strings, and nothing else but a port",
                )
            }
            Some(rules) if rules.iter().any(bad_port) => return Some(RULES_PORT),
            _ => {}
        }
    } else if statement
        .get("use")
        .is_some_and(|written| written.get("host").is_some() && bad_port(written))
    {
        return Some(FLAT_PORT);
    }
    None
}
