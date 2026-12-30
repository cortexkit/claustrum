//! Match a website review against the stable rules of its pinned secret row.

use super::secret_edit_init::{canonical_rules, mint_rule_id};
use crate::agent_secret::{
    self, SecretRule, SecretScope, UseTarget, ValidationError, DEFAULT_SECRET_PORT,
};
use rusqlite::{params, Connection};
use std::collections::{BTreeMap, BTreeSet};

/// A durable destination mismatch is different from a missing review or an uncovered use.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Coverage {
    Changed,
    Unavailable,
    Available { allows_use: bool },
}

impl Coverage {
    pub(crate) fn covers_any(self) -> bool {
        matches!(self, Self::Available { .. })
    }

    pub(crate) fn allows_use(self) -> bool {
        matches!(self, Self::Available { allows_use: true })
    }
}

/// A named API key's flow target describes a prefix to review, not a concrete use URL.
pub(crate) fn validate_flow_destination(target: &UseTarget) -> Result<(), ValidationError> {
    if let UseTarget::ApiKey {
        scheme,
        port,
        host,
        path,
        query,
    } = target
    {
        if scheme != "https"
            || *port != DEFAULT_SECRET_PORT
            || host.contains('*')
            || query.is_some()
        {
            return Err(ValidationError::InvalidParams);
        }
        if path != "/" {
            agent_secret::validate_path_prefix(path)?;
        }
    }
    Ok(())
}

/// Narrow a matching API key to the single host and path prefix the automation asked to review.
pub(crate) fn flow_destination(live: &SecretScope, target: &UseTarget) -> Option<SecretScope> {
    let UseTarget::ApiKey { host, path, .. } = target else {
        return None;
    };
    let scope = live
        .for_automation(target.address())
        .filter(|scope| target.matches(scope))?;
    let location = match scope {
        SecretScope::ApiKey { location, .. } | SecretScope::ApiKeyRules { location, .. } => {
            location
        }
        _ => return None,
    };
    Some(SecretScope::ApiKey {
        host: host.clone(),
        path_prefix: (path != "/").then(|| path.clone()),
        location,
    })
}

pub(crate) fn seed_rules(
    conn: &Connection,
    incarnation: &str,
    scope: &SecretScope,
) -> rusqlite::Result<()> {
    if super::read_schema_version(conn)? < super::SECRET_EDIT_SCHEMA_VERSION {
        return Ok(());
    }
    for rule in canonical_rules(scope)?.into_iter().collect::<BTreeSet<_>>() {
        conn.execute(
            "INSERT INTO agent_secret_rules (incarnation, local_id, rule) VALUES (?1, ?2, ?3)",
            params![incarnation, mint_rule_id()?, rule],
        )?;
    }
    Ok(())
}

pub(crate) fn covered_column(
    row: &rusqlite::Row<'_>,
    at: usize,
) -> rusqlite::Result<Option<String>> {
    Ok(row.get_ref(at)?.as_str().ok().map(str::to_owned))
}

fn stored_rules(
    conn: &Connection,
    incarnation: &str,
) -> rusqlite::Result<BTreeMap<String, String>> {
    let mut stmt = conn
        .prepare_cached("SELECT rule, local_id FROM agent_secret_rules WHERE incarnation = ?1")?;
    let rows = stmt.query_map([incarnation], |row| Ok((row.get(0)?, row.get(1)?)))?;
    rows.collect()
}

pub(super) fn single_rules(scope: &SecretScope) -> Vec<SecretScope> {
    match scope {
        SecretScope::ApiKeyRules { rules, location } => rules
            .iter()
            .map(|rule| {
                if rule.port.is_none() && !rule.host.starts_with("*.") {
                    SecretScope::ApiKey {
                        host: rule.host.clone(),
                        path_prefix: rule.path_prefix.clone(),
                        location: location.clone(),
                    }
                } else {
                    SecretScope::ApiKeyRules {
                        rules: vec![rule.clone()],
                        location: location.clone(),
                    }
                }
            })
            .collect(),
        SecretScope::SiteLoginOrigins { origins } => origins
            .iter()
            .map(|origin| SecretScope::SiteLogin {
                origin: origin.clone(),
            })
            .collect(),
        SecretScope::LocalProgram { .. } => Vec::new(),
        _ => vec![scope.clone()],
    }
}

fn api_rule(scope: &SecretScope) -> Option<SecretRule> {
    match scope {
        SecretScope::ApiKey {
            host, path_prefix, ..
        } => Some(SecretRule {
            host: host.clone(),
            path_prefix: path_prefix.clone(),
            port: None,
        }),
        SecretScope::ApiKeyRules { rules, .. } => match rules.as_slice() {
            [rule] => Some(rule.clone()),
            _ => None,
        },
        _ => None,
    }
}

fn contains_rule(live: &SecretScope, reviewed: &SecretScope) -> bool {
    let target = match reviewed {
        SecretScope::SiteLogin { origin } => UseTarget::SiteLogin {
            origin: origin.clone(),
        },
        _ => {
            let Some(rule) = api_rule(reviewed) else {
                return false;
            };
            let host = if let Some(suffix) = rule.host.strip_prefix("*.") {
                // A wildcard covers one label; only the same wildcard covers the whole rule.
                if api_rule(live).is_none_or(|live| live.host != rule.host) {
                    return false;
                }
                format!("a.{suffix}")
            } else {
                rule.host
            };
            UseTarget::ApiKey {
                scheme: "https".into(),
                host,
                port: rule.port.unwrap_or(DEFAULT_SECRET_PORT),
                path: rule.path_prefix.unwrap_or_else(|| "/".into()),
                query: None,
            }
        }
    };
    target.matches(live)
}

/// Capture the supporting rules at review time, never when an old review is used again.
pub(crate) fn snapshot(
    conn: &Connection,
    incarnation: &str,
    live: &SecretScope,
    reviewed: Option<&SecretScope>,
) -> rusqlite::Result<Option<String>> {
    if matches!(live, SecretScope::LocalProgram { .. }) {
        return Ok(None);
    }
    let rules = stored_rules(conn, incarnation)?;
    let mut ids = BTreeSet::new();
    let reviewed = reviewed.map(single_rules);
    for rule in single_rules(live) {
        if reviewed.as_ref().is_some_and(|reviewed| {
            !reviewed
                .iter()
                .any(|reviewed| contains_rule(&rule, reviewed))
        }) {
            continue;
        }
        for key in canonical_rules(&rule)? {
            if let Some(id) = rules.get(&key) {
                ids.insert(id);
            }
        }
    }
    serde_json::to_string(&ids)
        .map(Some)
        .map_err(|_| super::rusqlite_err("website review encoding failed"))
}

pub(super) fn decode_set(covered: Option<&str>) -> Option<BTreeSet<String>> {
    let list: Vec<String> = serde_json::from_str(covered?).ok()?;
    let ids: BTreeSet<_> = list.into_iter().collect();
    ids.iter()
        .all(|id| {
            id.len() == 32
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .then_some(ids)
}

pub(crate) fn has_set(covered: Option<&str>) -> bool {
    decode_set(covered).is_some()
}

pub(crate) fn check_local(
    conn: &Connection,
    incarnation: &str,
    live: &SecretScope,
    destination: Option<&str>,
    covered: Option<&str>,
    target: Option<&UseTarget>,
) -> rusqlite::Result<Coverage> {
    let reviewed = destination.and_then(|raw| parse_local_destination(live.kind(), raw));
    if destination.is_some() && reviewed.is_none() {
        return Ok(Coverage::Unavailable);
    }
    check(conn, incarnation, live, reviewed.as_ref(), covered, target)
}

pub(crate) fn parse_local_destination(kind: &str, raw: &str) -> Option<SecretScope> {
    let fields = serde_json::from_str(raw).ok()?;
    SecretScope::from_use(kind, &fields).ok()
}

/// A read-only view of the same rules used to decide whether a permission can serve.
#[derive(Default)]
pub(crate) struct ListedCoverage {
    any: bool,
    effective: Vec<SecretScope>,
}

impl ListedCoverage {
    pub(crate) fn any(&self) -> bool {
        self.any
    }

    pub(crate) fn covers(
        &self,
        baseline: &SecretScope,
        methods: Option<&serde_json::Value>,
    ) -> Option<serde_json::Value> {
        subset(baseline, &self.effective, &[], methods)
    }

    pub(crate) fn scope(&self) -> Option<SecretScope> {
        scope_of(&self.effective)
    }
}

pub(crate) fn listed(
    conn: &Connection,
    incarnation: &str,
    live: &SecretScope,
    reviewed: Option<&SecretScope>,
    covered: Option<&str>,
) -> rusqlite::Result<ListedCoverage> {
    let (coverage, effective) = evaluate(conn, incarnation, live, reviewed, covered, None)?;
    Ok(ListedCoverage {
        any: coverage.covers_any(),
        effective,
    })
}

pub(crate) fn listed_local(
    conn: &Connection,
    incarnation: &str,
    live: &SecretScope,
    destination: Option<&str>,
    covered: Option<&str>,
) -> rusqlite::Result<ListedCoverage> {
    let reviewed = destination.and_then(|raw| parse_local_destination(live.kind(), raw));
    if destination.is_some() && reviewed.is_none() {
        return Ok(ListedCoverage::default());
    }
    listed(conn, incarnation, live, reviewed.as_ref(), covered)
}

/// Only a creation rule is known to support a remote grant. Added rules may support
/// it, but only the other computer knows what its permission reviewed.
pub(super) fn listed_remote(
    conn: &Connection,
    incarnation: &str,
    live: &SecretScope,
    signed: &SecretScope,
    methods: Option<&serde_json::Value>,
) -> rusqlite::Result<Option<serde_json::Value>> {
    let mut confirmed = Vec::new();
    let mut unconfirmed = Vec::new();
    if same_website_kind_and_location(live, signed) {
        let mut stmt = conn.prepare_cached(
            "SELECT rule, sync_id IS NULL FROM agent_secret_rules WHERE incarnation=?1",
        )?;
        let ids = stmt
            .query_map([incarnation], |row| {
                Ok((row.get(0)?, row.get::<_, bool>(1)?))
            })?
            .collect::<rusqlite::Result<BTreeMap<String, bool>>>()?;
        let live = single_rules(live)
            .into_iter()
            .map(|rule| {
                let creation = canonical_rules(&rule)?
                    .first()
                    .and_then(|key| ids.get(key))
                    .copied();
                Ok((rule, creation))
            })
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for rule in single_rules(signed) {
            let mut supporting = live
                .iter()
                .filter(|(candidate, _)| contains_rule(candidate, &rule));
            if let Some((_, creation)) = supporting.next() {
                if *creation == Some(true)
                    || supporting.any(|(_, creation)| *creation == Some(true))
                {
                    confirmed.push(rule);
                } else {
                    unconfirmed.push(rule);
                }
            }
        }
    }
    Ok(subset(live, &confirmed, &unconfirmed, methods))
}

fn same_website_kind_and_location(live: &SecretScope, signed: &SecretScope) -> bool {
    live.kind() == signed.kind() && live.use_fields()["location"] == signed.use_fields()["location"]
}

fn subset(
    baseline: &SecretScope,
    effective: &[SecretScope],
    unconfirmed: &[SecretScope],
    methods: Option<&serde_json::Value>,
) -> Option<serde_json::Value> {
    let all = single_rules(baseline);
    if all.is_empty()
        || (unconfirmed.is_empty()
            && all.len() == effective.len()
            && all.iter().all(|rule| effective.contains(rule)))
    {
        return None;
    }
    let fields = |rules: &[SecretScope]| {
        let scope = scope_of(rules).map_or(serde_json::Value::Null, |scope| scope.use_fields());
        let (plural, singular) = if baseline.is_site_login() {
            ("origins", scope.get("origin").cloned())
        } else {
            let rule = scope
                .as_object()
                .cloned()
                .filter(|fields| fields.contains_key("host"))
                .map(|mut fields| {
                    fields.remove("location");
                    serde_json::Value::Object(fields)
                });
            ("rules", rule)
        };
        serde_json::json!({plural: scope.get(plural).cloned().unwrap_or_else(|| {
            serde_json::Value::Array(singular.into_iter().collect())
        })})
    };
    let mut covers = fields(effective);
    if let Some(methods) = methods {
        covers["methods"] = methods.clone();
    }
    if !unconfirmed.is_empty() {
        covers["unconfirmed"] = fields(unconfirmed);
    }
    Some(covers)
}

/// With no target this asks whether anything remains covered. With a target it also
/// requires both the reviewed destination and one of its supporting live rules to allow it.
/// Callers check the holder, method and incarnation independently.
pub(crate) fn check(
    conn: &Connection,
    incarnation: &str,
    live: &SecretScope,
    reviewed: Option<&SecretScope>,
    covered: Option<&str>,
    target: Option<&UseTarget>,
) -> rusqlite::Result<Coverage> {
    Ok(evaluate(conn, incarnation, live, reviewed, covered, target)?.0)
}

/// A pending answer cannot introduce any destination outside the stored review.
pub(crate) fn covers_review(
    conn: &Connection,
    incarnation: &str,
    live: &SecretScope,
    reviewed: &SecretScope,
    covered: Option<&str>,
) -> rusqlite::Result<bool> {
    let (coverage, effective) = evaluate(conn, incarnation, live, Some(reviewed), covered, None)?;
    Ok(coverage.covers_any()
        && single_rules(reviewed)
            .iter()
            .all(|rule| effective.contains(rule)))
}

/// A new record keeping an existing permission can only show its still-covered destination.
pub(crate) fn effective_scope(
    conn: &Connection,
    incarnation: &str,
    live: &SecretScope,
    reviewed: Option<&SecretScope>,
    covered: Option<&str>,
) -> rusqlite::Result<Option<SecretScope>> {
    let (_, effective) = evaluate(conn, incarnation, live, reviewed, covered, None)?;
    Ok(scope_of(&effective))
}

fn scope_of(effective: &[SecretScope]) -> Option<SecretScope> {
    let first = effective.first()?;
    let scope = match first {
        SecretScope::ApiKey { location, .. } | SecretScope::ApiKeyRules { location, .. } => {
            let rules: Vec<_> = effective.iter().filter_map(api_rule).collect();
            match rules.as_slice() {
                [rule] if rule.port.is_none() && !rule.host.starts_with("*.") => {
                    SecretScope::ApiKey {
                        host: rule.host.clone(),
                        path_prefix: rule.path_prefix.clone(),
                        location: location.clone(),
                    }
                }
                _ => SecretScope::ApiKeyRules {
                    rules,
                    location: location.clone(),
                },
            }
        }
        SecretScope::SiteLogin { .. } if effective.len() > 1 => SecretScope::SiteLoginOrigins {
            origins: effective
                .iter()
                .flat_map(|scope| scope.sites().iter().cloned())
                .collect(),
        },
        _ => first.clone(),
    };
    scope.canonicalized().ok()
}

fn evaluate(
    conn: &Connection,
    incarnation: &str,
    live: &SecretScope,
    reviewed: Option<&SecretScope>,
    covered: Option<&str>,
    target: Option<&UseTarget>,
) -> rusqlite::Result<(Coverage, Vec<SecretScope>)> {
    if matches!(live, SecretScope::LocalProgram { .. }) {
        return Ok((
            if reviewed.is_some_and(|reviewed| reviewed != live) {
                Coverage::Changed
            } else {
                Coverage::Available {
                    allows_use: target.is_none_or(|target| target.matches(live)),
                }
            },
            Vec::new(),
        ));
    }
    let Some(covered) = decode_set(covered) else {
        return Ok((Coverage::Unavailable, Vec::new()));
    };
    if reviewed.is_some_and(|reviewed| !same_website_kind_and_location(live, reviewed)) {
        return Ok((Coverage::Changed, Vec::new()));
    }
    if covered.is_empty() {
        return Ok((Coverage::Unavailable, Vec::new()));
    }
    let ids = stored_rules(conn, incarnation)?;
    let mut effective = Vec::new();
    let mut allows_use = false;
    let signed_rules = reviewed.map(single_rules);
    for rule in single_rules(live) {
        if !canonical_rules(&rule)?
            .iter()
            .any(|key| ids.get(key).is_some_and(|id| covered.contains(id)))
        {
            continue;
        }
        if let Some(signed_rules) = &signed_rules {
            for signed in signed_rules
                .iter()
                .filter(|signed| contains_rule(&rule, signed))
            {
                if !effective.contains(signed) {
                    effective.push(signed.clone());
                }
                allows_use |=
                    target.is_none_or(|target| target.matches(signed) && target.matches(&rule));
            }
        } else {
            allows_use |= target.is_none_or(|target| target.matches(&rule));
            if !effective.contains(&rule) {
                effective.push(rule);
            }
        }
    }
    Ok((
        if effective.is_empty() {
            Coverage::Unavailable
        } else {
            Coverage::Available { allows_use }
        },
        effective,
    ))
}
