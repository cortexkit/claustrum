//! Generator for the published vocabulary. It reads the same typed release
//! rules that the signer uses and that signed policies carry to the token minter.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::LazyLock;

use cingulate_grant::Action;
use cingulate_grant::{Effect, Group};
use serde::{Serialize, Serializer};

use super::{
    definition_digest, encode_jcs, github_rule_set_for_named_release, permission_rank,
    policy_sha256, Class, Kind, Request, RuleSet,
};

mod presentation;

/// Starting test runs and releases has a row of its own on the Permissions page, so that a
/// person can remove it there alone. The group has only this action.
pub(crate) const START_RUNS_GROUP: &str = "github.group.start_runs";
pub(crate) const START_RUNS_ACTION: &str = "github.actions.workflow.dispatch";
pub(crate) const DELETE_COMMENTS_GROUP: &str = "github.group.delete_comments";
pub(crate) const DELETE_ISSUE_ACTION: &str = "comment_delete";
pub(crate) const DELETE_REVIEW_ACTION: &str = "review_comment_delete";
pub(crate) const LABEL_ISSUES_GROUP: &str = "github.group.label_issues";
pub(crate) const LABEL_ISSUES_ACTION: &str = "issue_label";

const V1_RULES_RELEASE: &str = "cortexkit-defaults-2026.12.6";
const V1_3_RULES_RELEASE: &str = "cortexkit-defaults-2026.12.7";
const V1_4_RULES_RELEASE: &str = "cortexkit-defaults-2026.12.8";
const V1_5_RULES_RELEASE: &str = "cortexkit-defaults-2026.12.9";
const V1_6_RULES_RELEASE: &str = "cortexkit-defaults-2026.12.10";
const V1_7_RULES_RELEASE: &str = "cortexkit-defaults-2026.12.11";
static RELEASE_RULES: LazyLock<Vec<RuleSet>> = LazyLock::new(|| {
    [
        V1_RULES_RELEASE,
        V1_3_RULES_RELEASE,
        V1_4_RULES_RELEASE,
        V1_5_RULES_RELEASE,
        V1_6_RULES_RELEASE,
        V1_7_RULES_RELEASE,
    ]
    .into_iter()
    .filter_map(|release| github_rule_set_for_named_release(release).ok())
    .collect()
});

fn release_rules(release: &str) -> Option<&'static RuleSet> {
    RELEASE_RULES
        .iter()
        .find(|rules| rules.source.release == release)
}

/// A kind from the newest release behind a vocabulary version. That release keeps
/// every kind of the older one unchanged, so it answers for all versions.
pub(crate) fn release_kind(kind: &str) -> Option<&'static Kind> {
    release_rules(GRANTED_VERSION.rules_release)?.kind(kind)
}

pub(crate) fn release_kinds() -> Option<&'static [Kind]> {
    Some(&release_rules(GRANTED_VERSION.rules_release)?.kinds)
}

type DisplayEntry = (&'static str, &'static str, Effect);
type PreReads = &'static [(&'static str, &'static [&'static str])];

struct GroupedAction {
    display: DisplayEntry,
    group: &'static str,
    pre_reads: &'static [&'static str],
}

#[derive(Clone, Copy)]
pub(crate) struct Version<'a> {
    kind: &'static str,
    rules_release: &'static str,
    pre_reads: PreReads,
    presentation: &'a [DisplayEntry],
    /// Display entries for actions that the first version doesn't have.
    added: &'static [DisplayEntry],
    /// The original groups, selected by action effect when there is no explicit group.
    groups: &'static [DisplayEntry],
    extra_groups: &'static [&'static [DisplayEntry]],
    grouped_actions: &'static [&'static [GroupedAction]],
}

impl Version<'_> {
    fn grouped_actions(&self) -> impl Iterator<Item = &'static GroupedAction> {
        self.grouped_actions.iter().copied().flatten()
    }
}

pub(crate) const V1: Version<'static> = Version {
    kind: "github-vocabulary/v1",
    rules_release: V1_RULES_RELEASE,
    pre_reads: &[],
    presentation: presentation::V1,
    added: &[],
    groups: &[],
    extra_groups: &[],
    grouped_actions: &[],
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
pub(crate) const V1_3: Version<'static> = Version {
    kind: "github-vocabulary/v1.3",
    rules_release: V1_3_RULES_RELEASE,
    added: presentation::V1_3_ADDED,
    ..V1_2
};
/// Adds only denied kinds to the rules, so it has no new action or display entry:
/// `added` stays `V1_3_ADDED` and denied kinds never become actions.
pub(crate) const V1_4: Version<'static> = Version {
    kind: "github-vocabulary/v1.4",
    rules_release: V1_4_RULES_RELEASE,
    ..V1_3
};

pub(crate) const V1_5: Version<'static> = Version {
    kind: "github-vocabulary/v1.5",
    rules_release: V1_5_RULES_RELEASE,
    extra_groups: &[presentation::V1_5_GROUPS],
    grouped_actions: &[presentation::V1_5_ACTIONS],
    ..V1_4
};

pub(crate) const V1_6: Version<'static> = Version {
    kind: "github-vocabulary/v1.6",
    rules_release: V1_6_RULES_RELEASE,
    extra_groups: &[presentation::V1_5_GROUPS, presentation::V1_6_GROUPS],
    grouped_actions: &[presentation::V1_5_ACTIONS, presentation::V1_6_ACTIONS],
    ..V1_5
};

pub(crate) const V1_7: Version<'static> = Version {
    kind: "github-vocabulary/v1.7",
    rules_release: V1_7_RULES_RELEASE,
    extra_groups: &[
        presentation::V1_5_GROUPS,
        presentation::V1_6_GROUPS,
        presentation::V1_7_GROUPS,
    ],
    grouped_actions: &[
        presentation::V1_5_ACTIONS,
        presentation::V1_6_ACTIONS,
        presentation::V1_7_ACTIONS,
    ],
    ..V1_6
};

#[cfg(test)]
pub(crate) const LATER_READ: &str = "github.later.get";

pub(crate) const CARRIED_VERSIONS: &[Version<'static>] =
    &[V1, V1_1, V1_2, V1_3, V1_4, V1_5, V1_6, V1_7];
/// The version whose groups the vault offers a bot. It only decides what is offered:
/// grants of every carried version stay valid.
const GRANTED_VERSION: Version<'static> = V1_7;
/// The version whose groups replace an old signed policy: Read, Change and Send. A person
/// chose that policy before the newer groups existed, so the migration never adds them.
const MIGRATED_VERSION: Version<'static> = V1_4;

/// Compiled actions and groups for a release's carried GitHub vocabulary versions.
/// Withdraw a version by removing it from `CARRIED_VERSIONS`, not by deleting its
/// definition or historical pins.
pub(crate) struct CarriedGithubVocabulary {
    actions: Vec<VocabularyAction<'static>>,
    groups: Vec<GithubActionGroup<'static>>,
    fallbacks: Vec<FallbackAction>,
}

/// An action whose definition contains a fallback kind, with every other read
/// action of one vocabulary version that has it.
struct FallbackAction {
    id: &'static str,
    definition_digest: String,
    other_reads: Vec<(&'static str, String)>,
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

#[derive(Debug, Serialize)]
pub(crate) struct GithubActionGroup<'a> {
    pub(crate) id: &'static str,
    #[serde(skip)]
    version: &'static str,
    pub(crate) label: &'static str,
    pub(crate) effect: Effect,
    #[serde(serialize_with = "serialize_member_ids")]
    pub(crate) members: Vec<GithubGroupMember<'a>>,
    pub(crate) digest: String,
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
        Self::from_vocabularies(
            versions.iter().filter_map(|version| {
                vocabulary(release_rules(version.rules_release)?, version).ok()
            }),
        )
    }

    /// The carried versions plus an invented later one that names one more read.
    #[cfg(test)]
    pub(crate) fn with_later_read_for_test() -> Self {
        const LATER_ADDED: &[DisplayEntry] = &[
            presentation::V1_3_ADDED[0],
            (LATER_READ, "Read a later item", Effect::Read),
        ];
        static LATER: LazyLock<RuleSet> = LazyLock::new(|| {
            let mut rules = release_rules(V1_3_RULES_RELEASE).unwrap().clone();
            let mut read = rules.kind("github.pull_request.get").unwrap().clone();
            read.kind = LATER_READ.into();
            let Request::Rest(rest) = &mut read.requests[0] else {
                panic!("expected a REST request");
            };
            rest.path = "/repos/{owner}/{repo}/later/{id}".into();
            rules.kinds.push(read);
            RuleSet::parse_canonical(&rules.canonical_bytes().unwrap()).unwrap()
        });
        let later = Version {
            kind: "github-vocabulary/later",
            added: LATER_ADDED,
            ..V1_3
        };
        let carried = CARRIED_VERSIONS
            .iter()
            .map(|version| vocabulary(release_rules(version.rules_release).unwrap(), version));
        Self::from_vocabularies(
            carried
                .chain([vocabulary(&LATER, &later)])
                .map(Result::unwrap),
        )
    }

    fn from_vocabularies(vocabularies: impl IntoIterator<Item = Vocabulary<'static>>) -> Self {
        let mut actions = Vec::new();
        let mut groups = Vec::new();
        let mut fallbacks = Vec::new();
        for vocabulary in vocabularies {
            fallbacks.extend(fallback_actions(&vocabulary));
            actions.extend(vocabulary.actions);
            groups.extend(vocabulary.groups);
        }
        Self {
            actions,
            groups,
            fallbacks,
        }
    }

    fn find(&self, id: &str, digest: &str) -> Option<&VocabularyAction<'static>> {
        self.actions
            .iter()
            .find(|action| action.id == id && action.definition_digest == digest)
    }

    /// Whether a row that has exactly the action pairs in `granted` may use one of them.
    ///
    /// The fallback kind fits a request that adds an undeclared query parameter to an
    /// ordinary read. If a person removed that read from a bot but kept the fallback
    /// action, the read could still be sent. So the fallback action needs every other
    /// read action of at least one carried version that has the same pair. A later
    /// version that names one more read then leaves existing grants as they were.
    pub(crate) fn fallback_is_covered(
        &self,
        id: &str,
        digest: &str,
        granted: &BTreeSet<(&str, &str)>,
    ) -> bool {
        let mut versions = self
            .fallbacks
            .iter()
            .filter(|action| action.id == id && action.definition_digest == digest)
            .peekable();
        versions.peek().is_none()
            || versions.any(|action| {
                action
                    .other_reads
                    .iter()
                    .all(|(id, digest)| granted.contains(&(*id, digest.as_str())))
            })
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
    /// Read, Change and Send: what the policy migration offers, what every first
    /// permission card asks for, and what makes a repository count as permitted.
    pub(crate) fn migration_groups(&self) -> impl Iterator<Item = &GithubActionGroup<'static>> {
        self.groups
            .iter()
            .filter(|group| group.version == MIGRATED_VERSION.kind)
    }

    /// The offered groups beyond Read, Change and Send. A bot is asked for one only when
    /// its App's installation can use it.
    pub(crate) fn added_groups(&self) -> impl Iterator<Item = &GithubActionGroup<'static>> {
        self.groups.iter().filter(|group| {
            group.version == GRANTED_VERSION.kind
                && !self.migration_groups().any(|base| base.id == group.id)
        })
    }

    /// Whether an App installation with these GitHub permissions can get a token for every
    /// kind behind the group's actions.
    pub(crate) fn group_is_usable(
        &self,
        group: &GithubActionGroup<'_>,
        installation: &BTreeMap<String, String>,
    ) -> bool {
        group.members.iter().all(|member| {
            self.member_kinds(member).is_some_and(|kinds| {
                kinds.iter().all(|kind| {
                    release_kind(kind)
                        .and_then(Kind::agent_permissions)
                        .is_some_and(|needed| {
                            needed.iter().all(|(name, level)| {
                                installation.get(name).is_some_and(|granted| {
                                    permission_rank(granted) >= permission_rank(level)
                                })
                            })
                        })
                })
            })
        })
    }

    /// What a first permission card asks for: Read, Change and Send, and the added groups
    /// that the installation can use.
    pub(crate) fn first_card_groups(&self, installation: &BTreeMap<String, String>) -> Vec<Group> {
        self.migration_groups()
            .chain(
                self.added_groups()
                    .filter(|group| self.group_is_usable(group, installation)),
            )
            .map(GithubActionGroup::grant_group)
            .collect()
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
    pub(crate) fn read_action_for_test(&self, id: &str) -> Action {
        let action = self.actions.iter().find(|action| action.id == id).unwrap();
        Action {
            id: action.id.into(),
            definition_digest: action.definition_digest.clone(),
            label: action.label.into(),
            effect: action.effect,
        }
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
    for (&id, kind) in &kinds {
        // A denied kind names a refusal only: it belongs to `kinds` and to no action.
        if kind.class != Class::Denied
            && !grouped.contains(id)
            && definitions.insert(id, BTreeSet::from([id])).is_some()
        {
            return Err(format!("singleton kind {id} collides with an action ID").into());
        }
    }

    let mut display = BTreeMap::new();
    for (id, label, effect) in version
        .presentation
        .iter()
        .chain(version.added)
        .copied()
        .chain(version.grouped_actions().map(|action| action.display))
    {
        if display.insert(id, (label, effect)).is_some() {
            return Err(format!("duplicate vocabulary display entry for {id}").into());
        }
    }
    require_read_effect_for_equivalent_kinds(rules, &definitions, &display)?;
    for (id, pre_reads) in version.pre_reads.iter().copied().chain(
        version
            .grouped_actions()
            .map(|action| (action.display.0, action.pre_reads)),
    ) {
        let definition = definitions
            .get_mut(id)
            .ok_or_else(|| format!("unknown action {id} in vocabulary pre-read table"))?;
        for &pre_read in pre_reads {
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
        let resolved: Vec<_> = definition.iter().map(|kind| kinds[kind]).collect();
        let definition_digest = definition_digest(&resolved, Some(matcher_version))?;
        actions.push(VocabularyAction {
            id,
            label,
            effect,
            definition,
            definition_digest,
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

fn fallback_actions(vocabulary: &Vocabulary<'static>) -> Vec<FallbackAction> {
    let fallback_kinds: BTreeSet<_> = vocabulary
        .kinds
        .iter()
        .filter(|kind| kind.fallback)
        .map(|kind| kind.kind.as_str())
        .collect();
    vocabulary
        .actions
        .iter()
        .filter(|action| !action.definition.is_disjoint(&fallback_kinds))
        .map(|action| FallbackAction {
            id: action.id,
            definition_digest: action.definition_digest.clone(),
            other_reads: vocabulary
                .actions
                .iter()
                .filter(|other| other.effect == Effect::Read && other.id != action.id)
                .map(|other| (other.id, other.definition_digest.clone()))
                .collect(),
        })
        .collect()
}

fn compile_groups<'a>(
    actions: &[VocabularyAction<'a>],
    version: &Version<'_>,
) -> Result<Vec<GithubActionGroup<'a>>, Box<dyn Error>> {
    let display = || {
        version
            .groups
            .iter()
            .chain(version.extra_groups.iter().copied().flatten())
    };
    let mut group_members: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for action in actions {
        let group = match version
            .grouped_actions()
            .find(|entry| entry.display.0 == action.id)
        {
            Some(entry) => {
                display().find(|group| group.0 == entry.group && group.2 == action.effect)
            }
            None => version.groups.iter().find(|group| group.2 == action.effect),
        }
        .ok_or_else(|| {
            format!(
                "unsupported group effect {} for {}",
                action.effect.as_str(),
                action.id
            )
        })?;
        group_members
            .entry(group.0)
            .or_default()
            .push(GithubGroupMember {
                id: action.id,
                definition_digest: action.definition_digest.clone(),
            });
    }
    let mut groups = Vec::new();
    for &(id, label, effect) in display() {
        let mut members = group_members
            .remove(id)
            .ok_or_else(|| format!("group {id} has no members"))?;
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
    // RuleSet validation rejects REST overlap, except with a fallback kind, which
    // covers no request that fits another kind. It only admits equivalent reads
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
