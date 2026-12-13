//! Generator for the published vocabulary. It reads the same typed release
//! rules that the signer uses and that signed policies carry to the token minter.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::LazyLock;

use serde::Serialize;

use super::{encode_jcs, github_rule_set_for_named_release, policy_sha256, Kind, Request, RuleSet};

mod presentation;

const KIND: &str = "github-vocabulary/v1";
const RULES_RELEASE: &str = "cortexkit-defaults-2026.12.6";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Effect {
    Read,
    Change,
    Send,
}

#[derive(Serialize)]
struct Vocabulary<'a> {
    kind: &'static str,
    rules_release: &'a str,
    matcher_version: &'a str,
    hosts: &'a [String],
    redirect_hosts: &'a [String],
    kinds: Vec<&'a Kind>,
    actions: Vec<VocabularyAction<'a>>,
}

#[derive(Serialize)]
struct VocabularyAction<'a> {
    id: &'a str,
    label: &'static str,
    effect: Effect,
    definition: BTreeSet<&'a str>,
    definition_digest: String,
}

#[derive(Serialize)]
struct DigestInput<'a> {
    definition: Vec<&'a Kind>,
    matcher_version: &'a str,
}

pub(crate) fn supports_github_action(id: &str, digest: &str, kind: &str) -> bool {
    static ACTIONS: LazyLock<Option<Vec<VocabularyAction<'static>>>> = LazyLock::new(|| {
        static RULES: LazyLock<Option<RuleSet>> =
            LazyLock::new(|| github_rule_set_for_named_release(RULES_RELEASE).ok());
        vocabulary(RULES.as_ref()?, presentation::V1)
            .ok()
            .map(|vocabulary| vocabulary.actions)
    });
    ACTIONS
        .as_ref()
        .and_then(|actions| actions.iter().find(|action| action.id == id))
        .is_some_and(|action| {
            action.definition_digest == digest && action.definition.contains(kind)
        })
}

fn vocabulary<'a>(
    rules: &'a RuleSet,
    presentation: &[(&str, &'static str, Effect)],
) -> Result<Vocabulary<'a>, Box<dyn Error>> {
    let kinds: BTreeMap<_, _> = rules
        .kinds
        .iter()
        .map(|kind| (kind.kind.as_str(), kind))
        .collect();
    let mut definitions: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut grouped = BTreeSet::new();
    for action in &rules.actions {
        let members: BTreeSet<_> = action.legs.iter().map(|leg| leg.kind.as_str()).collect();
        grouped.extend(members.iter().copied());
        definitions.insert(&action.action, members);
    }
    for id in kinds.keys().copied().filter(|id| !grouped.contains(id)) {
        if definitions.insert(id, BTreeSet::from([id])).is_some() {
            return Err(format!("singleton kind {id} collides with an action ID").into());
        }
    }

    let mut display = BTreeMap::new();
    for &(id, label, effect) in presentation {
        if display.insert(id, (label, effect)).is_some() {
            return Err(format!("duplicate vocabulary display entry for {id}").into());
        }
    }
    let matcher_version = rules.extractor.as_str();
    let mut actions = Vec::new();
    for (id, definition) in definitions {
        let (label, effect) = display
            .remove(id)
            .ok_or_else(|| format!("missing vocabulary display entry for {id}"))?;
        let input = DigestInput {
            definition: definition.iter().map(|kind| kinds[kind]).collect(),
            matcher_version,
        };
        actions.push(VocabularyAction {
            id,
            label,
            effect,
            definition,
            definition_digest: policy_sha256(&encode_jcs(&input)?),
        });
    }
    if let Some((id, _)) = display.first_key_value() {
        return Err(format!("unused vocabulary display entry for {id}").into());
    }
    require_read_effect_for_equivalent_kinds(rules, &actions)?;

    Ok(Vocabulary {
        kind: KIND,
        rules_release: &rules.source.release,
        matcher_version,
        hosts: &rules.hosts,
        redirect_hosts: &rules.redirect_hosts,
        kinds: kinds.into_values().collect(),
        actions,
    })
}

fn require_read_effect_for_equivalent_kinds(
    rules: &RuleSet,
    actions: &[VocabularyAction<'_>],
) -> Result<(), String> {
    // RuleSet validation rejects REST overlap and only admits equivalent reads
    // among distinct kinds with the same GraphQL signature. The vocabulary
    // must not label any member of an equivalent group a change or a send.
    let mut groups = BTreeMap::<_, BTreeSet<_>>::new();
    for kind in &rules.kinds {
        for request in &kind.requests {
            if let Request::Graphql(request) = request {
                groups
                    .entry(super::matching::graphql_signature(request))
                    .or_default()
                    .insert(kind.kind.as_str());
            }
        }
    }
    for group in groups.values().filter(|group| group.len() > 1) {
        if let Some(action) = actions
            .iter()
            .find(|a| a.effect != Effect::Read && !a.definition.is_disjoint(group))
        {
            return Err(format!(
                "equivalent kinds {group:?} require read effect, but {} is {:?}",
                action.id, action.effect
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
