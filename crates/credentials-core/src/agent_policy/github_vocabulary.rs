//! Generator for the published vocabulary. It reads the same typed release
//! rules that the signer uses and that signed policies carry to the token minter.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::LazyLock;

use cingulate_grant::Action;
use cingulate_grant::{Effect, Group};
use serde::{Serialize, Serializer};

use super::{
    encode_jcs, github_rule_set_for_named_release, policy_sha256, Class, Kind, Request, RuleSet,
};

mod presentation;

const RULES_RELEASE: &str = "cortexkit-defaults-2026.12.6";
static RELEASE_RULES: LazyLock<Option<RuleSet>> =
    LazyLock::new(|| github_rule_set_for_named_release(RULES_RELEASE).ok());

pub(crate) fn release_kind(kind: &str) -> Option<&'static Kind> {
    RELEASE_RULES
        .as_ref()?
        .kinds
        .iter()
        .find(|rule| rule.kind == kind)
}

type DisplayEntry = (&'static str, &'static str, Effect);
type PreReads = &'static [(&'static str, &'static [&'static str])];

#[derive(Clone, Copy)]
pub(crate) struct Version<'a> {
    kind: &'static str,
    pre_reads: PreReads,
    presentation: &'a [DisplayEntry],
    groups: &'static [DisplayEntry],
}

pub(crate) const V1: Version<'static> = Version {
    kind: "github-vocabulary/v1",
    pre_reads: &[],
    presentation: presentation::V1,
    groups: &[],
};
pub(crate) const V1_1: Version<'static> = Version {
    kind: "github-vocabulary/v1.1",
    pre_reads: presentation::V1_1_PRE_READS,
    ..V1
};
pub(crate) const V1_2: Version<'static> = Version {
    kind: "github-vocabulary/v1.2",
    groups: presentation::V1_2_GROUPS,
    ..V1_1
};

pub(crate) const CARRIED_VERSIONS: &[Version<'static>] = &[V1, V1_1, V1_2];

/// Compiled actions and groups for a release's carried GitHub vocabulary versions.
/// Withdraw a version by removing it from `CARRIED_VERSIONS`, not by deleting its
/// definition or historical pins.
pub(crate) struct CarriedGithubVocabulary {
    actions: Vec<VocabularyAction<'static>>,
    groups: Vec<GithubActionGroup<'static>>,
}

pub(crate) static DEFAULT_GITHUB_VOCABULARY: LazyLock<CarriedGithubVocabulary> =
    LazyLock::new(CarriedGithubVocabulary::default);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum GithubActionSupport {
    Unknown,
    Matched,
    DisplayMismatch,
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    groups: Vec<GithubActionGroup<'a>>,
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

#[derive(Debug, Serialize)]
pub(crate) struct GithubActionGroup<'a> {
    id: &'static str,
    #[serde(skip)]
    version: &'static str,
    pub(crate) label: &'static str,
    pub(crate) effect: Effect,
    #[serde(serialize_with = "serialize_member_ids")]
    pub(crate) members: Vec<GithubGroupMember<'a>>,
    digest: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct GithubGroupMember<'a> {
    pub(crate) id: &'a str,
    pub(crate) definition_digest: String,
}

#[derive(Serialize)]
struct GroupDigestInput<'a> {
    group: &'static str,
    kind: &'static str,
    members: &'a [GithubGroupMember<'a>],
}

fn serialize_member_ids<S>(
    members: &[GithubGroupMember<'_>],
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.collect_seq(members.iter().map(|member| member.id))
}

impl Default for CarriedGithubVocabulary {
    fn default() -> Self {
        Self::new(CARRIED_VERSIONS)
    }
}

impl CarriedGithubVocabulary {
    pub(crate) fn new(versions: &[Version<'_>]) -> Self {
        let mut actions = Vec::new();
        let mut groups = Vec::new();
        let vocabularies = RELEASE_RULES.iter().flat_map(|rules| {
            versions
                .iter()
                .filter_map(|version| vocabulary(rules, version).ok())
        });
        for vocabulary in vocabularies {
            actions.extend(vocabulary.actions);
            groups.extend(vocabulary.groups);
        }
        Self { actions, groups }
    }

    fn find(&self, id: &str, digest: &str) -> Option<&VocabularyAction<'static>> {
        self.actions
            .iter()
            .find(|action| action.id == id && action.definition_digest == digest)
    }

    pub(crate) fn supports_kind(&self, id: &str, digest: &str, kind: &str) -> bool {
        self.find(id, digest)
            .is_some_and(|action| action.definition.contains(kind))
    }

    #[cfg(test)]
    pub(crate) fn check_action(&self, action: &Action) -> GithubActionSupport {
        self.check_display(
            &action.id,
            &action.definition_digest,
            &action.label,
            action.effect.as_str(),
        )
    }

    pub(crate) fn check_display(
        &self,
        id: &str,
        digest: &str,
        label: &str,
        effect: &str,
    ) -> GithubActionSupport {
        match self.find(id, digest) {
            None => GithubActionSupport::Unknown,
            Some(entry) if entry.matches_display(label, effect) => GithubActionSupport::Matched,
            Some(_) => GithubActionSupport::DisplayMismatch,
        }
    }
}

impl CarriedGithubVocabulary {
    pub(crate) fn migration_groups(&self) -> impl Iterator<Item = &GithubActionGroup<'static>> {
        self.groups
            .iter()
            .filter(|group| group.version == V1_2.kind)
    }

    pub(crate) fn member_kinds(&self, member: &GithubGroupMember<'_>) -> Option<&BTreeSet<&str>> {
        Some(&self.find(member.id, &member.definition_digest)?.definition)
    }

    pub(crate) fn find_group(&self, id: &str, digest: &str) -> Option<&GithubActionGroup<'static>> {
        self.groups.iter().find(|group| {
            group.id == id
                && group.digest == digest
                && group_digest(group.id, &group.members).is_ok_and(|actual| actual == digest)
        })
    }

    pub(crate) fn check_group_display(
        &self,
        id: &str,
        digest: &str,
        label: &str,
        effect: &str,
    ) -> GithubActionSupport {
        match self.find_group(id, digest) {
            None => GithubActionSupport::Unknown,
            Some(group) if group.label == label && group.effect.as_str() == effect => {
                GithubActionSupport::Matched
            }
            Some(_) => GithubActionSupport::DisplayMismatch,
        }
    }

    pub(crate) fn group_actions(&self, id: &str, digest: &str) -> Option<Vec<Action>> {
        self.find_group(id, digest)?
            .members
            .iter()
            .map(|member| {
                let action = self.find(member.id, &member.definition_digest)?;
                Some(Action {
                    id: action.id.into(),
                    definition_digest: action.definition_digest.clone(),
                    label: action.label.into(),
                    effect: action.effect,
                })
            })
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn group_contains_action(
        &self,
        group_id: &str,
        group_digest: &str,
        action_id: &str,
        action_digest: &str,
    ) -> bool {
        self.find_group(group_id, group_digest)
            .is_some_and(|group| {
                group.members.iter().any(|member| {
                    member.id == action_id && member.definition_digest == action_digest
                })
            })
    }
}

impl GithubActionGroup<'_> {
    pub(crate) fn grant_group(&self) -> Group {
        Group {
            id: self.id.into(),
            digest: self.digest.clone(),
            label: self.label.into(),
            effect: self.effect,
        }
    }
}

impl VocabularyAction<'_> {
    fn matches_display(&self, label: &str, effect: &str) -> bool {
        self.label == label && self.effect.as_str() == effect
    }
}

fn vocabulary<'a>(
    rules: &'a RuleSet,
    version: &Version<'_>,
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
    for &(id, label, effect) in version.presentation {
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
    let groups = if version.groups.is_empty() {
        Vec::new()
    } else {
        compile_groups(&actions, version)?
    };
    Ok(Vocabulary {
        kind: version.kind,
        rules_release: &rules.source.release,
        matcher_version,
        hosts: &rules.hosts,
        redirect_hosts: &rules.redirect_hosts,
        kinds: kinds.into_values().collect(),
        actions,
        groups,
    })
}

fn compile_groups<'a>(
    actions: &[VocabularyAction<'a>],
    version: &Version<'_>,
) -> Result<Vec<GithubActionGroup<'a>>, Box<dyn Error>> {
    let display = version.groups;
    for action in actions {
        if !display.iter().any(|entry| entry.2 == action.effect) {
            return Err(format!(
                "unsupported group effect {} for {}",
                action.effect.as_str(),
                action.id
            )
            .into());
        }
    }
    let mut groups = Vec::new();
    for &(id, label, effect) in display {
        let mut members: Vec<_> = actions
            .iter()
            .filter(|action| action.effect == effect)
            .map(|action| GithubGroupMember {
                id: action.id,
                definition_digest: action.definition_digest.clone(),
            })
            .collect();
        if members.is_empty() {
            return Err(format!("group {id} has no members").into());
        }
        members.sort_unstable_by_key(|member| member.id);
        let digest = group_digest(id, &members)?;
        groups.push(GithubActionGroup {
            id,
            version: version.kind,
            label,
            effect,
            members,
            digest,
        });
    }
    groups.sort_unstable_by_key(|group| group.id);
    Ok(groups)
}

fn group_digest(
    id: &'static str,
    members: &[GithubGroupMember<'_>],
) -> Result<String, Box<dyn Error>> {
    let input = GroupDigestInput {
        group: id,
        kind: "github-action-group/v1",
        members,
    };
    Ok(policy_sha256(&encode_jcs(&input)?))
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
