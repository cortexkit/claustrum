//! Generator for the published vocabulary. It reads the same typed release
//! rules that the signer uses and that signed policies carry to the token minter.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::LazyLock;

use serde::Serialize;

use super::{
    encode_jcs, github_rule_set_for_named_release, policy_sha256, Class, Kind, Request, RuleSet,
};

mod presentation;

const RULES_RELEASE: &str = "cortexkit-defaults-2026.12.6";

type DisplayEntry = (&'static str, &'static str, Effect);
type PreReads = &'static [(&'static str, &'static [&'static str])];

struct Version {
    kind: &'static str,
    pre_reads: PreReads,
}

const V1: Version = Version {
    kind: "github-vocabulary/v1",
    pre_reads: &[],
};
const V1_1: Version = Version {
    kind: "github-vocabulary/v1.1",
    pre_reads: presentation::V1_1_PRE_READS,
};

// A published version stays supported until explicitly withdrawn.
const CARRIED_VERSIONS: &[Version] = &[V1, V1_1];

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
    static RULES: LazyLock<Option<RuleSet>> =
        LazyLock::new(|| github_rule_set_for_named_release(RULES_RELEASE).ok());
    static ACTIONS: LazyLock<Vec<VocabularyAction<'static>>> = LazyLock::new(|| {
        let Some(rules) = RULES.as_ref() else {
            return Vec::new();
        };
        CARRIED_VERSIONS
            .iter()
            .filter_map(|version| vocabulary(rules, version, presentation::V1).ok())
            .flat_map(|vocabulary| vocabulary.actions)
            .collect()
    });
    ACTIONS.iter().any(|action| {
        action.id == id && action.definition_digest == digest && action.definition.contains(kind)
    })
}

fn vocabulary<'a>(
    rules: &'a RuleSet,
    version: &Version,
    presentation: &[DisplayEntry],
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
    require_read_effect_for_equivalent_kinds(rules, &definitions, &display)?;
    for (id, pre_reads) in version.pre_reads {
        let definition = definitions
            .get_mut(id)
            .ok_or_else(|| format!("unknown action {id} in vocabulary pre-read table"))?;
        for &pre_read in *pre_reads {
            let kind = kinds
                .get(pre_read)
                .ok_or_else(|| format!("unknown pre-read kind {pre_read} for {id}"))?;
            if kind.class != Class::Read
                || !matches!(display.get(pre_read), Some((_, Effect::Read)))
            {
                return Err(
                    format!("pre-read kind {pre_read} for {id} must have read effect").into(),
                );
            }
            definition.insert(pre_read);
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
    Ok(Vocabulary {
        kind: version.kind,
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
    definitions: &BTreeMap<&str, BTreeSet<&str>>,
    display: &BTreeMap<&str, (&str, Effect)>,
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
        for (id, definition) in definitions {
            let Some((_, effect)) = display.get(id) else {
                continue;
            };
            if *effect != Effect::Read && !definition.is_disjoint(group) {
                return Err(format!(
                    "equivalent kinds {group:?} require read effect, but {id} is {effect:?}"
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
