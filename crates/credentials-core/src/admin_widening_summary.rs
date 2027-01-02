use super::super::store_agent_secrets::desktop::MAX_OPERATOR_SUMMARY_SCALARS;
use super::{Principal, WideningClass, WideningEffect, WideningEffects};
use crate::store::GrantOperation;
use std::collections::{BTreeMap, BTreeSet};

const MAX_PRINCIPAL_DISPLAY_NAME_SCALARS: usize = 48;
const INCOMPLETE: &str = " (access list incomplete)";

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180b}'..='\u{180f}' |
            '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' |
            '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{e0000}'..='\u{e0fff}')
}

fn valid_summary(s: &str) -> bool {
    (1..=MAX_OPERATOR_SUMMARY_SCALARS).contains(&s.chars().count()) && !s.chars().any(forbidden)
}

fn display_principal(principal: &Principal, names: &BTreeMap<Principal, String>) -> String {
    let id = if principal.kind == "handle" {
        principal.id.get(..8).unwrap_or(&principal.id)
    } else {
        &principal.id
    };
    let qualified = format!("{}:{id}", principal.kind);
    let name: String = names
        .get(principal)
        .into_iter()
        .flat_map(|name| name.chars())
        .filter(|&c| !forbidden(c))
        .collect();
    let name = name.trim();
    if name.is_empty() {
        return qualified;
    }
    if name.chars().count() > MAX_PRINCIPAL_DISPLAY_NAME_SCALARS {
        let prefix: String = name
            .chars()
            .take(MAX_PRINCIPAL_DISPLAY_NAME_SCALARS - 1)
            .collect();
        format!("{prefix}… ({qualified})")
    } else {
        format!("{name} ({qualified})")
    }
}

fn access_verb(operation: GrantOperation) -> &'static str {
    match operation {
        GrantOperation::Read => "read",
        GrantOperation::Sign => "sign with",
        GrantOperation::Open => "open with",
        GrantOperation::List => "list",
        GrantOperation::Deposit => "deposit",
        GrantOperation::AccountToken => "get account tokens with",
        GrantOperation::Seal => "seal with",
        GrantOperation::PolicyToken => "get policy tokens with",
        GrantOperation::InstallationToken => "get installation tokens with",
        GrantOperation::AccountIdentity => "read the CortexKit account for",
    }
}

fn effect_names(effect: &WideningEffect) -> (Option<&Principal>, Option<&str>) {
    match effect {
        WideningEffect::Access { principal, id, .. } => (Some(principal), Some(id)),
        WideningEffect::Grant {
            principal,
            selector_kind,
            selector,
            ..
        } => (
            Some(principal),
            (*selector_kind == "exact").then_some(selector),
        ),
        WideningEffect::Revive(id)
        | WideningEffect::SshTarget { id, .. }
        | WideningEffect::KeepOnlyHere(id)
        | WideningEffect::KeepOwnValueHere(id)
        | WideningEffect::MoveLogin { id, .. } => (None, Some(id)),
        WideningEffect::Item { credential_id, .. } => (None, credential_id.as_deref()),
        WideningEffect::Switch { .. }
        | WideningEffect::ModuleSecretPutBack { .. }
        | WideningEffect::ModuleSecretSetAside { .. }
        | WideningEffect::Descriptor { .. }
        | WideningEffect::DropDescriptor(_)
        | WideningEffect::Incomplete { .. } => (None, None),
    }
}

fn render_item(effect: &WideningEffect, names: &BTreeMap<Principal, String>) -> String {
    match effect {
        WideningEffect::Access {
            principal,
            id,
            operation,
        } => format!(
            "Let {} {} {id}",
            display_principal(principal, names),
            access_verb(*operation)
        ),
        WideningEffect::Grant {
            principal,
            selector_kind,
            selector,
            operation,
            may_activate,
        } => {
            let principal = display_principal(principal, names);
            let target = match *selector_kind {
                "exact" => selector.clone(),
                "none" => "(no selector)".into(),
                _ => format!("{selector_kind} {selector}"),
            };
            if *may_activate {
                format!("may activate {principal} {target} {operation}")
            } else {
                format!("Let {principal} {operation} {target}")
            }
        }
        WideningEffect::Revive(id) => format!("Revive {id}"),
        WideningEffect::KeepOnlyHere(id) => {
            format!("Stop syncing {id} and delete it from all other computers")
        }
        WideningEffect::KeepOwnValueHere(id) => {
            format!("Stop syncing {id}; all other computers keep their own values")
        }
        // The daemon asks with the computer's name instead, which this store doesn't know.
        WideningEffect::MoveLogin { to, id } => {
            format!("Let {to} hold the sign-in {id} from now on")
        }
        WideningEffect::Switch { name, enabled } => {
            format!("Turn {} {name}", if *enabled { "on" } else { "off" })
        }
        WideningEffect::Descriptor { service, field } => format!("Change {service} {field}"),
        WideningEffect::DropDescriptor(service) => format!("drop descriptor {service}"),
        WideningEffect::ModuleSecretPutBack { module, name, .. } => {
            format!("Put back module secret {name} in {module}")
        }
        WideningEffect::ModuleSecretSetAside { module, name, .. } => {
            format!("Set aside module secret {name} in {module}")
        }
        WideningEffect::SshTarget {
            id,
            user,
            host,
            port,
        } => {
            let user = user
                .as_ref()
                .map_or_else(String::new, |user| format!("{user}@"));
            let port = port.map_or_else(String::new, |port| format!(":{port}"));
            format!("Let agents use {id} for SSH to {user}{host}{port}")
        }
        WideningEffect::Item {
            action,
            names,
            credential_id,
        } => std::iter::once(*action)
            .chain(names.iter().map(String::as_str))
            .chain(credential_id.as_deref())
            .collect::<Vec<_>>()
            .join(" "),
        WideningEffect::Incomplete { .. } => {
            unreachable!("fallback effects are not listed as known additions")
        }
    }
}

struct Item<'a> {
    text: String,
    principal: Option<&'a Principal>,
    key: Option<&'a str>,
}

fn counted(items: &[Item<'_>]) -> (usize, usize, usize) {
    let principals = items
        .iter()
        .filter_map(|item| item.principal)
        .collect::<BTreeSet<_>>()
        .len();
    let keys = items
        .iter()
        .filter_map(|item| item.key)
        .collect::<BTreeSet<_>>()
        .len();
    let other = items
        .iter()
        .filter(|item| item.principal.is_none() && item.key.is_none())
        .count();
    (principals, keys, other)
}

fn omitted(shown: &[Item<'_>], remaining: &[Item<'_>]) -> usize {
    let shown_principals: BTreeSet<_> = shown.iter().filter_map(|item| item.principal).collect();
    let shown_keys: BTreeSet<_> = shown.iter().filter_map(|item| item.key).collect();
    let principals: BTreeSet<_> = remaining
        .iter()
        .filter_map(|item| item.principal)
        .filter(|principal| !shown_principals.contains(principal))
        .collect();
    let keys: BTreeSet<_> = remaining
        .iter()
        .filter_map(|item| item.key)
        .filter(|key| !shown_keys.contains(key))
        .collect();
    let other = remaining
        .iter()
        .filter(|item| item.principal.is_none() && item.key.is_none())
        .count();
    // Different operations on already-listed keys can still be omitted.
    (principals.len() + keys.len() + other).max(1)
}

fn plural(number: usize, one: &str, many: &str) -> String {
    format!("{number} {}", if number == 1 { one } else { many })
}

/// The parts of CortexKit that work with this computer's account key, by the names people know.
fn account_key_part(principal: &Principal) -> Option<&'static str> {
    if principal.kind != "reserved" {
        return None;
    }
    match principal.id.as_str() {
        "callosum" => Some("Connected Devices"),
        "ckbus" => Some("the Message Bus"),
        "entorhinal" => Some("Fonsos and Projects"),
        _ => None,
    }
}

/// Everybody on "Careful" meets this question while adding a computer to their account, so it
/// has no key id or module id. Only for what belongs to that step: another program, another key
/// or another use of this one gets the exact wording.
fn account_key(effects: &[&WideningEffect]) -> Option<String> {
    let mut parts = Vec::new();
    let mut key = None;
    for effect in effects {
        let WideningEffect::Access {
            principal,
            id,
            operation: GrantOperation::Read | GrantOperation::AccountToken,
        } = effect
        else {
            return None;
        };
        if !crate::account_approval::is_machine_key(id) || *key.get_or_insert(id) != id {
            return None;
        }
        let part = account_key_part(principal)?;
        if !parts.contains(&part) {
            parts.push(part);
        }
    }
    let who = match parts.as_slice() {
        [] => return None,
        [only] => (*only).to_owned(),
        [first @ .., last] => format!("{} and {last}", first.join(", ")),
    };
    Some(format!(
        "Let {who} use this computer's key for your CortexKit account"
    ))
}

/// The question for a key that gets new groups. `None` when it can't be shown in full
/// on one line; the caller then keeps the general wording.
pub(super) fn added_groups(
    id: &str,
    added: &BTreeSet<String>,
    effects: &WideningEffects,
    names: &BTreeMap<Principal, String>,
) -> Option<String> {
    use super::super::store_agent_secrets::credential_permissions::group_label;

    let labels: Vec<_> = added
        .iter()
        .map(|group| format!("\"{}\"", group_label(group).unwrap_or(group)))
        .collect();
    let groups = match labels.as_slice() {
        [] => return None,
        [only] => format!("the group {only}"),
        [first @ .., last] => format!("the groups {} and {last}", first.join(", ")),
    };
    let access: Vec<_> = effects
        .iter()
        .filter_map(|effect| match effect {
            WideningEffect::Access {
                principal,
                operation,
                ..
            } => Some((principal, *operation)),
            _ => None,
        })
        .collect();
    let readers: BTreeSet<_> = access.iter().map(|(principal, _)| *principal).collect();
    let verb = match access.first() {
        Some((_, first)) if access.iter().all(|(_, operation)| operation == first) => {
            access_verb(*first)
        }
        _ => "use",
    };
    let mut question = format!("Add {id} to {groups}");
    match readers.iter().next() {
        Some(only) if readers.len() == 1 => question.push_str(&format!(
            ". {} can then {verb} it",
            display_principal(only, names)
        )),
        Some(_) => question.push_str(&format!(". {} programs can then {verb} it", readers.len())),
        None => {}
    }
    if effects
        .iter()
        .any(|effect| matches!(effect, WideningEffect::Incomplete { .. }))
    {
        question.push_str(INCOMPLETE);
    }
    valid_summary(&question).then_some(question)
}

/// The question for a plugin that gets grants with its approval. `None` for any other
/// change, or when not even the first grant can be shown.
fn enrollment_grants(effects: &[&WideningEffect], incomplete: bool) -> Option<String> {
    use super::super::store_agent_secrets::credential_permissions::group_label;

    let mut approval = None;
    let mut grants = Vec::new();
    for effect in effects {
        match effect {
            WideningEffect::Item {
                action: super::ENROLL_ACTION,
                ..
            } => approval = Some(render_item(effect, &BTreeMap::new())),
            WideningEffect::Grant {
                selector_kind,
                selector,
                operation,
                ..
            } => {
                let verb = operation
                    .parse()
                    .map_or(*operation, |operation| access_verb(operation));
                let target = match *selector_kind {
                    "exact" => selector.clone(),
                    "category" => {
                        format!(
                            "the group \"{}\"",
                            group_label(selector).unwrap_or(selector)
                        )
                    }
                    kind => format!("{kind} {selector}"),
                };
                grants.push(format!("{verb} {target}"));
            }
            _ => return None,
        }
    }
    let approval = approval?;
    // A grant with characters that a prompt can't show safely must not disappear behind
    // "and 1 more". The caller then uses the general wording.
    if grants.iter().any(|grant| grant.chars().any(forbidden)) {
        return None;
    }
    (1..=grants.len()).rev().find_map(|shown| {
        let rest = match grants.len() - shown {
            0 => String::new(),
            rest => format!(" and {rest} more"),
        };
        let question = format!(
            "{approval}. It can then {}{rest}{}",
            grants[..shown].join(", "),
            if incomplete { INCOMPLETE } else { "" }
        );
        valid_summary(&question).then_some(question)
    })
}

pub(super) fn render(
    class: WideningClass,
    effects: &WideningEffects,
    names: &BTreeMap<Principal, String>,
    automations: usize,
) -> Option<String> {
    if effects.is_empty() {
        return None;
    }
    let incomplete = effects
        .iter()
        .any(|effect| matches!(effect, WideningEffect::Incomplete { .. }));
    let mut known: Vec<_> = effects
        .iter()
        .filter(|effect| !matches!(effect, WideningEffect::Incomplete { .. }))
        .collect();
    known.sort_by_key(|effect| {
        matches!(
            effect,
            WideningEffect::Grant {
                may_activate: true,
                ..
            }
        )
    });
    if let Some(question) = enrollment_grants(&known, incomplete) {
        return Some(question);
    }
    if !incomplete && automations == 0 {
        if let Some(question) = account_key(&known) {
            return Some(question);
        }
    }
    // A single principal and permission can be stated once, followed by its keys.
    let shared_access = known.first().and_then(|first| match first {
        WideningEffect::Access { principal, operation, .. } if known.iter().all(|effect| matches!(effect,
            WideningEffect::Access { principal: other, operation: op, .. } if principal == other && operation == op
        )) => Some((principal, *operation)),
        _ => None,
    });
    let items: Vec<_> = known
        .into_iter()
        .map(|effect| {
            let (principal, key) = effect_names(effect);
            let text = if let (Some(_), Some(key)) = (shared_access, key) {
                key.to_owned()
            } else {
                render_item(effect, names)
            };
            Item {
                text,
                principal,
                key,
            }
        })
        .collect();

    let (principals, keys, changes) = counted(&items);
    let mut suffix = if incomplete {
        INCOMPLETE.to_owned()
    } else {
        String::new()
    };
    if automations > 0 {
        use super::super::flow_entries::flow_automations;
        suffix.push_str(&format!(
            "; keep {} using the new key",
            flow_automations(automations)
        ));
    }
    let fallback = || {
        let action = match class {
            WideningClass::Reach => "Change key access",
            WideningClass::Conditional | WideningClass::Never => "Change vault access",
            WideningClass::Always => "Approve a vault access change",
        };
        if incomplete {
            format!("{action}{suffix}")
        } else if class == WideningClass::Reach && principals > 0 {
            format!(
                "Give {} access to {}{suffix}",
                plural(principals, "program", "programs"),
                plural(keys, "key", "keys")
            )
        } else {
            format!(
                "{action} ({}; {}; {}){suffix}",
                plural(principals, "program", "programs"),
                plural(keys, "key", "keys"),
                plural(changes, "other change", "other changes")
            )
        }
    };

    let prefix = shared_access.map_or_else(String::new, |(principal, operation)| {
        format!(
            "Let {} {} ",
            display_principal(principal, names),
            access_verb(operation)
        )
    });
    // Check omitted items as well, so truncation never conceals an unsafe id.
    if items.iter().any(|item| {
        item.text.chars().any(forbidden)
            || item
                .principal
                .is_some_and(|p| p.kind.chars().chain(p.id.chars()).any(forbidden))
    }) || effects.iter().any(|effect| {
        matches!(effect, WideningEffect::Incomplete { ids, .. }
        if ids.iter().any(|id| id.chars().any(forbidden)))
    }) {
        return Some(fallback());
    }
    let separator = if shared_access.is_some() { ", " } else { "; " };
    let mut list = prefix;
    let mut best = None;
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            list.push_str(separator);
        }
        list.push_str(&item.text);
        if list.chars().count() > MAX_OPERATOR_SUMMARY_SCALARS {
            break;
        }
        let next = index + 1;
        let candidate = if next == items.len() {
            format!("{list}{suffix}")
        } else {
            format!(
                "{list} and {} more{suffix}",
                omitted(&items[..next], &items[next..])
            )
        };
        if valid_summary(&candidate) {
            best = Some(candidate);
        }
    }
    Some(best.unwrap_or_else(fallback))
}
