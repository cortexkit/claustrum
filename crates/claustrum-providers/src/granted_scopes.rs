//! The OAuth permissions a server granted, as opposed to those a sign-in asked for.

use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer};

use crate::own_client;
use crate::record::{CredentialKind, VaultRecord};
use crate::refresh_adapters::mcp;

/// THRESHOLD: one request names at most this many additional scopes.
pub const MAX_REQUESTED_SCOPES: usize = 512;
/// THRESHOLD: the names of one request hold at most this many bytes together.
pub const MAX_REQUESTED_SCOPE_BYTES: usize = 16 * 1024;
/// THRESHOLD: a listing repeats the grant in every reply, so an MCP server must not
/// be able to make it arbitrarily long. The bound is twice that of a request, which
/// leaves room for a full request on top of an equally long grant.
pub const MAX_GRANTED_SCOPES: usize = 2 * MAX_REQUESTED_SCOPES;
/// THRESHOLD: the names of one grant hold at most this many bytes together.
pub const MAX_GRANTED_SCOPE_BYTES: usize = 2 * MAX_REQUESTED_SCOPE_BYTES;

/// What a token reply said about the granted scopes.
///
/// `Debug` prints only which case it is: token replies are formatted into
/// diagnostics, and the names of a person's permissions don't belong there.
#[derive(Clone, Default, PartialEq, Eq)]
pub enum ReportedScope {
    /// The reply had no `scope`, or `null`.
    #[default]
    Omitted,
    /// Sorted and without duplicates; empty for an empty string.
    Named(Vec<String>),
    /// The reply had a `scope` that isn't a scope string or is too long to keep.
    Unreadable,
}

impl std::fmt::Debug for ReportedScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Omitted => "Omitted",
            Self::Named(_) => "Named(..)",
            Self::Unreadable => "Unreadable",
        })
    }
}

/// Never fails on an odd `scope`: the tokens beside it work without it, and refusing
/// the reply would throw away a refresh token that the server has already replaced.
impl<'de> Deserialize<'de> for ReportedScope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(match serde_json::Value::deserialize(deserializer)? {
            serde_json::Value::Null => Self::Omitted,
            serde_json::Value::String(raw) => {
                parse_grant(&raw).map_or(Self::Unreadable, Self::Named)
            }
            _ => Self::Unreadable,
        })
    }
}

/// RFC 6749 `scope-token`: printable ASCII without space, `"` and `\`.
fn is_scope_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
}

/// Split a space-separated scope string into sorted names without duplicates.
/// `None` if a name is malformed or the whole exceeds the limits of a grant.
pub(crate) fn parse_grant(raw: &str) -> Option<Vec<String>> {
    let names: BTreeSet<&str> = raw.split(' ').filter(|name| !name.is_empty()).collect();
    (names.len() <= MAX_GRANTED_SCOPES
        && names.iter().map(|name| name.len()).sum::<usize>() <= MAX_GRANTED_SCOPE_BYTES
        && names.iter().all(|name| is_scope_token(name)))
    .then(|| names.into_iter().map(str::to_owned).collect())
}

/// Whether a caller may ask for these additional scopes: at least one, within the
/// limits, each a valid name and none twice.
pub fn valid_request(scopes: &[String]) -> bool {
    (1..=MAX_REQUESTED_SCOPES).contains(&scopes.len())
        && scopes.iter().map(String::len).sum::<usize>() <= MAX_REQUESTED_SCOPE_BYTES
        && scopes.iter().all(|name| is_scope_token(name))
        && scopes.iter().collect::<BTreeSet<_>>().len() == scopes.len()
}

/// A sign-in that adds permissions to an existing one.
pub struct MoreAccess {
    /// What the existing sign-in was granted; `None` if that was never recorded.
    pub granted: Option<Vec<String>>,
    /// The additional scopes, already checked with [`valid_request`].
    pub added: Vec<String>,
}

impl MoreAccess {
    /// The scope string to request. Without a recorded grant, start from what an
    /// ordinary sign-in would request, so that the new one isn't smaller than that.
    pub(crate) fn request(&self, discovered: Option<&str>) -> String {
        let base: Vec<&str> = match &self.granted {
            Some(granted) => granted.iter().map(String::as_str).collect(),
            None => discovered
                .unwrap_or_default()
                .split_ascii_whitespace()
                .collect(),
        };
        base.into_iter()
            .chain(self.added.iter().map(String::as_str))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// The sorted names of `required` that `granted` lacks. `same` maps spellings that a
/// provider treats as one scope to a common name.
pub fn missing<'a>(
    required: &'a [String],
    granted: &'a [String],
    same: impl Fn(&'a str) -> &'a str,
) -> Vec<String> {
    let granted: BTreeSet<_> = granted.iter().map(|name| same(name)).collect();
    required
        .iter()
        .filter(|name| !granted.contains(same(name)))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// The sorted scopes this sign-in was granted, or `None` if the vault doesn't know.
///
/// Google Workspace and Slack store only a complete grant, so their credential's
/// `scopes` is the grant. For an MCP sign-in that field holds what was requested, and
/// the grant is recorded separately; records sealed without it stay unknown rather
/// than passing the request off as the grant.
pub fn for_record(record: &VaultRecord) -> Option<Vec<String>> {
    own_client::granted_scopes(record).or_else(|| for_mcp_record(record).map(<[String]>::to_vec))
}

/// The recorded grant of a generic or hosted MCP sign-in.
pub fn for_mcp_record(record: &VaultRecord) -> Option<&[String]> {
    (record.kind == CredentialKind::Oauth
        && matches!(
            record.refresh_adapter.as_deref(),
            Some(mcp::ADAPTER_NAME | mcp::GENERIC_ADAPTER_NAME)
        ))
    .then_some(record.granted_scopes.as_deref())
    .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owned(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// `count` different names of `len` bytes each.
    fn many(count: usize, len: usize) -> Vec<String> {
        (0..count).map(|n| format!("{n:0>len$}")).collect()
    }

    #[test]
    fn requested_scopes_accept_512_names_and_16_kib_and_refuse_one_more() {
        assert!(!valid_request(&[]));
        assert!(valid_request(&many(1, 4)));
        assert!(valid_request(&many(512, 4)));
        assert!(!valid_request(&many(513, 4)));
        assert!(valid_request(&many(512, 32)));
        let mut long = many(512, 32);
        long[0].push('x');
        assert!(!valid_request(&long));
    }

    #[test]
    fn requested_scopes_are_scope_tokens_without_repetition() {
        assert!(valid_request(&owned(&[
            "!",
            "#",
            "[",
            "]",
            "~",
            "a:b/c?d=e,f"
        ])));
        for bad in ["", " ", "a b", "a\tb", "a\"b", "a\\b", "a\u{7f}", "é"] {
            assert!(!valid_request(&owned(&["ok", bad])), "{bad:?}");
        }
        assert!(!valid_request(&owned(&["same", "other", "same"])));
        assert!(valid_request(&owned(&["same", "Same"])));
    }

    #[test]
    fn granted_scopes_accept_1024_names_and_32_kib_and_refuse_one_more() {
        let grant = |names: Vec<String>| parse_grant(&names.join(" ")).map(|names| names.len());
        assert_eq!(grant(many(1024, 4)), Some(1024));
        assert_eq!(grant(many(1025, 4)), None);
        assert_eq!(grant(many(1024, 32)), Some(1024));
        let mut long = many(1024, 32);
        long[0].push('x');
        assert_eq!(grant(long), None);
        // A repeated name counts once.
        assert_eq!(grant([many(1024, 4), many(1024, 4)].concat()), Some(1024));
    }

    #[test]
    fn reported_scope_reads_every_reply_without_failing_or_printing_names() {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            scope: ReportedScope,
        }
        for (raw, expected) in [
            ("{}", ReportedScope::Omitted),
            (r#"{"scope":null}"#, ReportedScope::Omitted),
            (r#"{"scope":""}"#, ReportedScope::Named(vec![])),
            (
                r#"{"scope":" write read  write "}"#,
                ReportedScope::Named(owned(&["read", "write"])),
            ),
            (r#"{"scope":["read"]}"#, ReportedScope::Unreadable),
            (r#"{"scope":7}"#, ReportedScope::Unreadable),
            (r#"{"scope":"read\nwrite"}"#, ReportedScope::Unreadable),
        ] {
            let body: Body = serde_json::from_str(raw).unwrap();
            assert!(body.scope == expected, "{raw}: {:?}", body.scope);
            assert!(!format!("{:?}", body.scope).contains("write"));
        }
    }

    #[test]
    fn more_access_requests_the_whole_recorded_grant() {
        let more = |granted: Option<&[&str]>| MoreAccess {
            granted: granted.map(owned),
            added: owned(&["new", "b"]),
        };
        // The recorded grant replaces the discovered scope, which may name less or more.
        assert_eq!(more(Some(&["z", "b"])).request(Some("found")), "b new z");
        assert_eq!(more(Some(&[])).request(Some("found")), "b new");
        assert_eq!(more(None).request(Some("found also")), "also b found new");
        assert_eq!(more(None).request(None), "b new");
    }

    #[test]
    fn missing_names_are_the_required_ones_that_were_not_granted() {
        let (required, granted) = (owned(&["write", "read", "mail"]), owned(&["e-mail"]));
        let lost = missing(&required, &granted, |scope| match scope {
            "e-mail" => "mail",
            scope => scope,
        });
        assert_eq!(lost, ["read", "write"]);
        assert!(missing(&[], &[], |scope| scope).is_empty());
    }
}
