use std::{env, fs, path::Path};

use serde_json::{json, Value};

use super::*;

mod groups;

const FILE: &str = "github-vocabulary.json";
const PUBLISHED: &[u8] =
    include_bytes!("../../../../../test-vectors/github-vocabulary-v1/github-vocabulary.json");
const PUBLISHED_V1_1: &[u8] =
    include_bytes!("../../../../../test-vectors/github-vocabulary-v1.1/github-vocabulary.json");
const PUBLISHED_V1_2: &[u8] =
    include_bytes!("../../../../../test-vectors/github-vocabulary-v1.2/github-vocabulary.json");
const PUBLISHED_V1_3: &[u8] =
    include_bytes!("../../../../../test-vectors/github-vocabulary-v1.3/github-vocabulary.json");
const PUBLISHED_V1_4: &[u8] =
    include_bytes!("../../../../../test-vectors/github-vocabulary-v1.4/github-vocabulary.json");
const PUBLISHED_V1_5: &[u8] =
    include_bytes!("../../../../../test-vectors/github-vocabulary-v1.5/github-vocabulary.json");
const PUBLISHED_V1_6: &[u8] =
    include_bytes!("../../../../../test-vectors/github-vocabulary-v1.6/github-vocabulary.json");
const PUBLISHED_V1_7: &[u8] =
    include_bytes!("../../../../../test-vectors/github-vocabulary-v1.7/github-vocabulary.json");

// Keep published pins here after withdrawal so a newly carried version cannot
// change the presentation of a pair shared only with a withdrawn version.
const HISTORY: &[(&str, &[u8], &str)] = &[
    (
        "github-vocabulary/v1",
        PUBLISHED,
        "62298a8cb76c88b4e332020c4ca2e1ec889ebbb59b95d67d133852f6e7277362",
    ),
    (
        "github-vocabulary/v1.1",
        PUBLISHED_V1_1,
        "28969cee3d732f0eb54e6c015199489d8c12bac4a060d756130b4a17c0056b7e",
    ),
    (
        "github-vocabulary/v1.2",
        PUBLISHED_V1_2,
        "d7a8c441310bc43c378b39b5ac2cd5a402ba626e1fff92b4084ada41adf80064",
    ),
    (
        "github-vocabulary/v1.3",
        PUBLISHED_V1_3,
        "59fdba177984d491abb04f9218ac8c6e9e2f0ee7472b1cc21a189180b467c3c1",
    ),
    (
        "github-vocabulary/v1.4",
        PUBLISHED_V1_4,
        "c7d66ee57b8e8a2442488c9ecc4c2025ba543d3e3d8293e6a3f229ca86a2cc32",
    ),
    (
        "github-vocabulary/v1.5",
        PUBLISHED_V1_5,
        "0c28061ded9c6217d032a0fcb8356bfa7b3852ae1807258ca4fa82c3cda5eab9",
    ),
    (
        "github-vocabulary/v1.6",
        PUBLISHED_V1_6,
        "0ab1a79e3ea410beb61786353568f1359e33eb39d86efbaffc39a2d18611b3d7",
    ),
    (
        "github-vocabulary/v1.7",
        PUBLISHED_V1_7,
        "8b7b859a7bbb685311eb6958373ea8d403d3b4fb94801b42051ad27cbe9d71ec",
    ),
];

const JOB_LOG: &str = "github.actions.job_log";
const JOB_GET: &str = "github.actions.job.get";

fn release() -> RuleSet {
    release_for(&V1)
}

fn release_for(version: &Version<'_>) -> RuleSet {
    github_rule_set_for_named_release(version.rules_release).unwrap()
}

fn generate(rules: &RuleSet, version: &Version<'_>) -> Result<Vec<u8>, Box<dyn Error>> {
    Ok(encode_jcs(&vocabulary(rules, version)?)?)
}

fn published() -> Value {
    serde_json::from_slice(PUBLISHED).unwrap()
}

fn pinned_history() -> BTreeMap<&'static str, Value> {
    HISTORY
        .iter()
        .map(|&(kind, bytes, digest)| {
            assert_eq!(policy_sha256(bytes), digest, "historical bytes for {kind}");
            let document: Value = serde_json::from_slice(bytes).unwrap();
            assert_eq!(document["kind"], kind);
            (kind, document)
        })
        .collect()
}

fn presentation_pins(document: &Value) -> impl Iterator<Item = (&str, &str, &str, &str)> {
    document["actions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|action| {
            let text = |field| action[field].as_str().unwrap();
            (
                text("id"),
                text("definition_digest"),
                text("label"),
                text("effect"),
            )
        })
}

fn check_historical_presentation(
    carried: &CarriedGithubVocabulary,
    history: &BTreeMap<&str, Value>,
) -> Result<(), String> {
    for (version, document) in history {
        for (id, digest, label, effect) in presentation_pins(document) {
            for entry in carried
                .actions
                .iter()
                .filter(|entry| entry.id == id && entry.definition_digest == digest)
            {
                if !entry.matches_display(label, effect) {
                    return Err(format!(
                        "{id} ({digest}) changes the label or effect pinned by {version}"
                    ));
                }
            }
        }
    }
    Ok(())
}

#[test]
fn github_vocabulary_pins_every_carried_version_and_keeps_withdrawn_history() {
    let history = pinned_history();
    for version in CARRIED_VERSIONS {
        let rules = release_for(version);
        let generated = vocabulary(&rules, version).unwrap();
        let actual: Vec<_> = generated
            .actions
            .iter()
            .map(|action| {
                (
                    action.id,
                    action.definition_digest.as_str(),
                    action.label,
                    action.effect.as_str(),
                )
            })
            .collect();
        let published: Vec<_> = presentation_pins(&history[version.kind]).collect();
        assert_eq!(actual, published, "carried version {}", version.kind);
    }
    check_historical_presentation(&DEFAULT_GITHUB_VOCABULARY, &history).unwrap();
}

#[test]
fn github_vocabulary_rejects_relabeling_a_pair_from_a_withdrawn_version() {
    let history = pinned_history();
    let (_, digest, _, _) = presentation_pins(&history[V1_1.kind])
        .find(|&(id, ..)| id == JOB_LOG)
        .unwrap();
    let next = Version {
        kind: "github-vocabulary/v2",
        ..V1_1
    };
    let unchanged = CarriedGithubVocabulary::new(&[V1, next]);
    assert!(unchanged.supports_kind(JOB_LOG, digest, JOB_GET));
    assert!(!CarriedGithubVocabulary::new(&[V1]).supports_kind(JOB_LOG, digest, JOB_GET));
    check_historical_presentation(&unchanged, &history).unwrap();

    let mut renamed = presentation::V1.to_vec();
    renamed
        .iter_mut()
        .find(|entry| entry.0 == JOB_LOG)
        .unwrap()
        .1 = "Renamed job log";
    let next = Version {
        presentation: &renamed,
        ..next
    };
    let changed = CarriedGithubVocabulary::new(&[V1, next]);
    assert!(
        changed.supports_kind(JOB_LOG, digest, JOB_GET),
        "the label does not change the pair"
    );
    assert_eq!(
        check_historical_presentation(&changed, &history),
        Err(format!(
            "{JOB_LOG} ({digest}) changes the label or effect pinned by {}",
            V1_1.kind
        )),
    );
}

#[test]
fn regenerates_github_vocabulary_v1() {
    assert_regenerates(&V1, "github-vocabulary-v1");
}

#[test]
fn regenerates_github_vocabulary_with_pre_reads_v1_1() {
    assert_regenerates(&V1_1, "github-vocabulary-v1.1");
}

#[test]
fn regenerates_github_vocabulary_with_groups_v1_2() {
    assert_regenerates(&V1_2, "github-vocabulary-v1.2");
}

#[test]
fn regenerates_github_vocabulary_with_fallback_read_v1_3() {
    assert_regenerates(&V1_3, "github-vocabulary-v1.3");
}

#[test]
fn regenerates_github_vocabulary_with_denied_kinds_v1_4() {
    assert_regenerates(&V1_4, "github-vocabulary-v1.4");
}

#[test]
fn regenerates_github_vocabulary_with_workflow_writes_v1_5() {
    assert_regenerates(&V1_5, "github-vocabulary-v1.5");
}

#[test]
fn regenerates_github_vocabulary_with_comment_deletion_v1_6() {
    assert_regenerates(&V1_6, "github-vocabulary-v1.6");
}

#[test]
fn regenerates_github_vocabulary_with_issue_labels_v1_7() {
    assert_regenerates(&V1_7, "github-vocabulary-v1.7");
}

fn assert_regenerates(version: &Version<'_>, directory: &str) {
    let bytes = generate(&release_for(version), version).unwrap();
    let generated_digest = policy_sha256(&bytes);
    let sums = format!("{generated_digest}  {FILE}\n");
    let out = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(directory);
    if env::var("CK_EMIT_GITHUB_VOCABULARY").as_deref() == Ok("1") {
        fs::create_dir_all(&out).unwrap();
        fs::write(out.join(FILE), bytes).unwrap();
        fs::write(out.join("SHA256SUMS"), sums).unwrap();
        return;
    }
    let published = fs::read(out.join(FILE)).unwrap();
    assert!(
        bytes == published,
        "regenerated {directory} SHA-256 {generated_digest} differs from published {}",
        policy_sha256(&published)
    );
    assert_eq!(sums, fs::read_to_string(out.join("SHA256SUMS")).unwrap());
}

#[test]
fn v1_1_adds_only_the_listed_pre_reads_without_changing_labels_or_effects() {
    let rules = release();
    let v1 = vocabulary(&rules, &V1).unwrap();
    let v1_1 = vocabulary(&rules, &V1_1).unwrap();
    assert_eq!(v1.actions.len(), v1_1.actions.len());
    let mut additions = Vec::new();
    for (before, after) in v1.actions.iter().zip(&v1_1.actions) {
        assert_eq!(before.id, after.id);
        assert_eq!(before.effect, after.effect, "effect for {}", before.id);
        assert_eq!(before.label, after.label, "label for {}", before.id);
        assert!(before.definition.is_subset(&after.definition));
        let added: Vec<_> = after
            .definition
            .difference(&before.definition)
            .copied()
            .collect();
        if added.is_empty() {
            assert_eq!(before.definition_digest, after.definition_digest);
        } else {
            assert_ne!(before.definition_digest, after.definition_digest);
            additions.push((after.id, added));
        }
    }
    assert_eq!(
        additions,
        [
            ("comment_edit", vec!["github.issue_comment.get"]),
            (
                "comment_edit_last",
                vec!["github.issue_comment.get", "github.issue_comments.list"]
            ),
            ("github.actions.job_log", vec!["github.actions.job.get"]),
            ("issue_edit", vec!["github.issue.get"]),
            ("pr_dequeue", vec!["github.pull_request.queue_state.get"]),
            ("pr_draft", vec!["github.pull_request.get"]),
            ("pr_edit", vec!["github.pull_request.get"]),
            ("pr_enqueue", vec!["github.pull_request.queue_state.get"]),
            ("pr_ready", vec!["github.pull_request.get"]),
            (
                "resolve_thread",
                vec!["github.pull_request.get", "github.review_thread.get"]
            ),
            ("stack_add", vec!["github.pull_request.get"]),
            ("stack_create", vec!["github.pull_request.get"]),
            ("stack_unstack", vec!["github.stack.get"]),
            ("unresolve_thread", vec!["github.review_thread.get"]),
        ]
    );
}

#[test]
fn github_action_digest_uses_only_the_matching_version_definition() {
    const ACTION: &str = "github.actions.job_log";
    const PRE_READ: &str = "github.actions.job.get";
    let digest = |bytes| {
        let vocabulary: Value = serde_json::from_slice(bytes).unwrap();
        vocabulary["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|action| action["id"] == ACTION)
            .unwrap()["definition_digest"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let v1 = digest(PUBLISHED);
    let v1_1 = digest(PUBLISHED_V1_1);
    assert!(
        DEFAULT_GITHUB_VOCABULARY.supports_kind(ACTION, &v1, ACTION),
        "v1 still supports its original kind"
    );
    assert!(
        DEFAULT_GITHUB_VOCABULARY.supports_kind(ACTION, &v1_1, PRE_READ),
        "v1.1 supports its pre-read"
    );
    assert!(
        !DEFAULT_GITHUB_VOCABULARY.supports_kind(ACTION, &v1, PRE_READ),
        "v1 does not gain a pre-read"
    );
    assert!(
        !DEFAULT_GITHUB_VOCABULARY.supports_kind(ACTION, &"0".repeat(64), ACTION),
        "unknown digest is refused"
    );
}

#[test]
fn github_vocabulary_checks_display_only_for_carried_action_pairs() {
    let history = pinned_history();
    let (_, digest, label, _) = presentation_pins(&history[V1_1.kind])
        .find(|&(id, ..)| id == JOB_LOG)
        .unwrap();
    let mut action = Action {
        id: JOB_LOG.into(),
        definition_digest: digest.into(),
        label: label.into(),
        effect: Effect::Read,
    };
    let withdrawn = CarriedGithubVocabulary::new(&[V1]);
    let latest = CarriedGithubVocabulary::new(&[V1_1]);
    assert_eq!(
        withdrawn.check_action(&action),
        GithubActionSupport::Unknown
    );
    assert_eq!(latest.check_action(&action), GithubActionSupport::Matched);
    assert_eq!(
        DEFAULT_GITHUB_VOCABULARY.check_action(&action),
        GithubActionSupport::Matched
    );

    action.label.push_str(" (renamed)");
    assert_eq!(
        latest.check_action(&action),
        GithubActionSupport::DisplayMismatch
    );
    assert_eq!(
        withdrawn.check_action(&action),
        GithubActionSupport::Unknown
    );

    action.label = label.into();
    action.effect = Effect::Send;
    assert_eq!(
        latest.check_action(&action),
        GithubActionSupport::DisplayMismatch
    );

    let (id, digest, label, _) = presentation_pins(&history[V1.kind])
        .find(|&(id, ..)| id == JOB_GET)
        .unwrap();
    let shared = Action {
        id: id.into(),
        definition_digest: digest.into(),
        label: label.into(),
        effect: Effect::Read,
    };
    assert_eq!(
        withdrawn.check_action(&shared),
        GithubActionSupport::Matched
    );
    assert_eq!(latest.check_action(&shared), GithubActionSupport::Matched);
}

#[test]
fn github_vocabulary_rejects_unknown_kinds_as_pre_reads() {
    let version = Version {
        pre_reads: &[("comment_edit", &["github.unknown"])],
        ..V1_1
    };
    let problem = generate(&release(), &version).unwrap_err().to_string();
    assert!(
        problem.contains("unknown pre-read kind github.unknown for comment_edit"),
        "{problem}"
    );
}

#[test]
fn github_vocabulary_rejects_pre_reads_without_read_effect() {
    let mut presentation = presentation::V1.to_vec();
    let (_, _, effect) = presentation
        .iter_mut()
        .find(|(id, _, _)| *id == "github.actions.job.get")
        .unwrap();
    *effect = Effect::Change;
    let version = Version {
        presentation: &presentation,
        ..V1_1
    };
    let problem = generate(&release(), &version).unwrap_err().to_string();
    assert!(
        problem.contains(
            "pre-read kind github.actions.job.get for github.actions.job_log must have read effect"
        ),
        "{problem}"
    );
}

#[test]
fn published_github_action_digests_resolve_the_kind_definitions() {
    check_published_digests(PUBLISHED);
    check_published_digests(PUBLISHED_V1_1);
    check_published_digests(PUBLISHED_V1_2);
    check_published_digests(PUBLISHED_V1_3);
    check_published_digests(PUBLISHED_V1_4);
    check_published_digests(PUBLISHED_V1_5);
    check_published_digests(PUBLISHED_V1_6);
    check_published_digests(PUBLISHED_V1_7);
}

const DENIED_KINDS_V1_4: [&str; 6] = [
    "github.denied.access",
    "github.denied.hooks",
    "github.denied.runners",
    "github.denied.secrets",
    "github.denied.security_findings",
    "github.denied.traffic",
];

#[test]
fn published_v1_4_adds_only_denied_kinds_and_keeps_every_v1_3_digest() {
    let mut previous: Value = serde_json::from_slice(PUBLISHED_V1_3).unwrap();
    let mut current: Value = serde_json::from_slice(PUBLISHED_V1_4).unwrap();
    for (document, kind, release) in [
        (&mut previous, "v1.3", "2026.12.7"),
        (&mut current, "v1.4", "2026.12.8"),
    ] {
        let document = document.as_object_mut().unwrap();
        assert_eq!(
            document.remove("kind").unwrap(),
            format!("github-vocabulary/{kind}")
        );
        assert_eq!(
            document.remove("rules_release").unwrap(),
            format!("cortexkit-defaults-{release}")
        );
    }

    // Every action digest and group digest of v1.3 is identical in v1.4.
    let previous_kinds = previous.as_object_mut().unwrap().remove("kinds").unwrap();
    let current_kinds = current.as_object_mut().unwrap().remove("kinds").unwrap();
    assert_eq!(previous, current);

    let previous_kinds: Vec<Value> = serde_json::from_value(previous_kinds).unwrap();
    let current_kinds: Vec<Value> = serde_json::from_value(current_kinds).unwrap();
    assert_eq!(previous_kinds.len(), 60);
    assert_eq!(current_kinds.len(), 66);

    let mut added = Vec::new();
    for kind in current_kinds {
        let name = kind["kind"].as_str().unwrap().to_owned();
        if let Some(old) = previous_kinds
            .iter()
            .find(|old| old["kind"].as_str() == Some(name.as_str()))
        {
            assert_eq!(
                encode_jcs(&kind).unwrap(),
                encode_jcs(old).unwrap(),
                "kind {name} changed in canonical JSON"
            );
        } else {
            assert_eq!(kind["class"], "denied", "{name}");
            added.push(kind);
        }
    }
    assert_eq!(
        added
            .iter()
            .map(|kind| kind["kind"].as_str().unwrap())
            .collect::<Vec<_>>(),
        DENIED_KINDS_V1_4
    );

    let document: Value = serde_json::from_slice(PUBLISHED_V1_4).unwrap();
    for kind in &added {
        let name = kind["kind"].as_str().unwrap();
        for action in document["actions"].as_array().unwrap() {
            assert_ne!(action["id"].as_str().unwrap(), name);
            assert!(
                !action["definition"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|id| id.as_str() == Some(name)),
                "denied kind {name} is in action {}",
                action["id"]
            );
        }
        for group in document["groups"].as_array().unwrap() {
            assert!(
                !group["members"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|id| id.as_str() == Some(name)),
                "denied kind {name} is in group {}",
                group["id"]
            );
        }
    }

    let rules = release_for(&V1_4);
    let generated = vocabulary(&rules, &V1_4).unwrap();
    for name in DENIED_KINDS_V1_4 {
        assert!(generated.kinds.iter().any(|kind| kind.kind == name));
        assert!(generated
            .actions
            .iter()
            .all(|action| action.id != name && !action.definition.contains(name)));
        assert!(generated
            .groups
            .iter()
            .all(|group| group.members.iter().all(|member| member.id != name)));
    }

    // A grant row written under v1.3 (its groups and member action pairs) still
    // resolves in the carried vocabulary, including the fallback action.
    let carried = &*DEFAULT_GITHUB_VOCABULARY;
    for group in document["groups"].as_array().unwrap() {
        let (id, digest) = (
            group["id"].as_str().unwrap(),
            group["digest"].as_str().unwrap(),
        );
        assert_eq!(
            carried.check_group_display(
                id,
                digest,
                group["label"].as_str().unwrap(),
                group["effect"].as_str().unwrap(),
            ),
            GithubActionSupport::Matched
        );
        assert_eq!(
            carried.group_actions(id, digest).unwrap().len(),
            group["members"].as_array().unwrap().len()
        );
    }
    let previous_doc: Value = serde_json::from_slice(PUBLISHED_V1_3).unwrap();
    let read_pairs: BTreeSet<(&str, &str)> = presentation_pins(&previous_doc)
        .filter(|(.., effect)| *effect == "read")
        .map(|(id, digest, ..)| (id, digest))
        .collect();
    let (_, fallback_digest, _, _) = presentation_pins(&previous_doc)
        .find(|(id, ..)| *id == "github.repo.read_other")
        .unwrap();
    assert!(carried.fallback_is_covered("github.repo.read_other", fallback_digest, &read_pairs));
}

#[test]
fn github_vocabulary_v1_5_preserves_every_v1_4_kind_action_and_group() {
    let previous: Value = serde_json::from_slice(PUBLISHED_V1_4).unwrap();
    let generated = generate(&release_for(&V1_5), &V1_5).unwrap();
    let current: Value = serde_json::from_slice(&generated).unwrap();
    for (field, key, added) in [
        ("kinds", "kind", 6),
        ("actions", "id", 6),
        ("groups", "id", 2),
    ] {
        let old = previous[field].as_array().unwrap();
        let new = current[field].as_array().unwrap();
        assert_eq!(new.len(), old.len() + added, "{field}");
        for entry in old {
            let id = &entry[key];
            assert_eq!(
                new.iter().find(|candidate| candidate[key] == *id),
                Some(entry),
                "v1.4 entry {id} changed in {field}"
            );
        }
    }
}

#[test]
fn github_vocabulary_v1_5_repeats_include_the_look_before_the_write() {
    let rules = release_for(&V1_5);
    let compiled = vocabulary(&rules, &V1_5).unwrap();
    for (id, label, reads) in [
        ("github.actions.run.cancel", "Cancel a test run", &[][..]),
        (
            "github.actions.run.force_cancel",
            "Force a test run to stop",
            &[][..],
        ),
        (
            "github.actions.run.rerun",
            "Repeat a test run",
            &["github.actions.run.get"][..],
        ),
        (
            "github.actions.run.rerun_failed",
            "Repeat the failed jobs of a test run",
            &["github.actions.run.get"][..],
        ),
        (
            "github.actions.job.rerun",
            "Repeat one job of a test run",
            &["github.actions.job.get", "github.actions.run.get"][..],
        ),
        (
            "github.actions.workflow.dispatch",
            "Start a workflow",
            &[][..],
        ),
    ] {
        let action = compiled
            .actions
            .iter()
            .find(|action| action.id == id)
            .unwrap();
        assert_eq!(action.label, label, "{id}");
        assert_eq!(action.effect, Effect::Send, "{id}");
        let expected = reads.iter().copied().chain([id]).collect::<BTreeSet<_>>();
        assert_eq!(action.definition, expected, "{id}");
        for kind in expected {
            assert!(DEFAULT_GITHUB_VOCABULARY.supports_kind(id, &action.definition_digest, kind));
        }
    }
}

#[test]
fn shared_definition_digest_preserves_a_published_github_digest() {
    let rules = release();
    let kind = rules
        .kinds
        .iter()
        .find(|kind| kind.kind == "add_issue_comment")
        .unwrap();
    assert_eq!(
        definition_digest(&[kind], Some(rules.extractor.as_str())).unwrap(),
        "050bff41fb2c09da3e0554b5d32d0de0c3b865a568cfaea81eba4a20d079619c"
    );
}

fn check_published_digests(bytes: &[u8]) {
    let vocabulary: Value = serde_json::from_slice(bytes).unwrap();
    assert_eq!(encode_jcs(&vocabulary).unwrap(), bytes);
    let kinds: BTreeMap<_, _> = vocabulary["kinds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|kind| (kind["kind"].as_str().unwrap(), kind))
        .collect();
    for action in vocabulary["actions"].as_array().unwrap() {
        let definition: Vec<_> = action["definition"]
            .as_array()
            .unwrap()
            .iter()
            .map(|id| kinds[id.as_str().unwrap()])
            .collect();
        let input = json!({
            "definition": definition,
            "matcher_version": vocabulary["matcher_version"],
        });
        assert_eq!(
            action["definition_digest"],
            policy_sha256(&encode_jcs(&input).unwrap()),
            "definition digest for {}",
            action["id"]
        );
    }
}

#[test]
fn published_github_kinds_are_complete_unique_and_reachable() {
    let rules = release();
    let vocabulary = published();
    assert_eq!(vocabulary["rules_release"], rules.source.release);
    assert_eq!(vocabulary["matcher_version"], rules.extractor);
    let mut expected = rules.kinds.clone();
    expected.sort_by(|a, b| a.kind.cmp(&b.kind));
    let actual: Vec<Kind> = serde_json::from_value(vocabulary["kinds"].clone()).unwrap();
    assert_eq!(actual, expected);

    let mut published_actions = BTreeMap::new();
    let mut reachable = BTreeSet::new();
    let mut previous = "";
    for action in vocabulary["actions"].as_array().unwrap() {
        let id = action["id"].as_str().unwrap();
        assert!(previous < id, "out-of-order or duplicate action {id}");
        previous = id;
        let members: Vec<_> = action["definition"]
            .as_array()
            .unwrap()
            .iter()
            .map(|id| id.as_str().unwrap())
            .collect();
        assert!(members.windows(2).all(|pair| pair[0] < pair[1]));
        reachable.extend(members.iter().copied());
        published_actions.insert(id, members);
    }
    let mut grouped = BTreeSet::new();
    for action in &rules.actions {
        let members: BTreeSet<_> = action.legs.iter().map(|leg| leg.kind.as_str()).collect();
        grouped.extend(members.iter().copied());
        assert_eq!(
            published_actions.remove(action.action.as_str()).unwrap(),
            members.into_iter().collect::<Vec<_>>(),
            "legs of {}",
            action.action
        );
    }
    let all: BTreeSet<_> = rules.kinds.iter().map(|kind| kind.kind.as_str()).collect();
    for &id in all.difference(&grouped) {
        assert_eq!(published_actions.remove(id).unwrap(), [id]);
    }
    assert!(published_actions.is_empty());
    assert_eq!(reachable, all);
}

#[test]
fn github_vocabulary_rejects_non_read_effects_on_equivalent_graphql_kinds() {
    let rules = release();
    for rejected in [Effect::Change, Effect::Send] {
        let mut presentation = presentation::V1.to_vec();
        let (_, _, effect) = presentation
            .iter_mut()
            .find(|(id, _, _)| *id == "github.pr.review_threads")
            .unwrap();
        *effect = rejected;
        let version = Version {
            presentation: &presentation,
            ..V1
        };
        let problem = generate(&rules, &version).unwrap_err().to_string();
        assert!(problem.contains("equivalent kinds"), "{problem}");
        assert!(problem.contains("github.pulls.open"), "{problem}");
        assert!(problem.contains("github.pr.review_threads"), "{problem}");
    }
}
