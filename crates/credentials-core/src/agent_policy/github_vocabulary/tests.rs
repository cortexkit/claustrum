use std::{env, fs, path::Path};

use serde_json::{json, Value};

use super::*;

const FILE: &str = "github-vocabulary.json";
const PUBLISHED: &[u8] =
    include_bytes!("../../../../../test-vectors/github-vocabulary-v1/github-vocabulary.json");
const PUBLISHED_V1_1: &[u8] =
    include_bytes!("../../../../../test-vectors/github-vocabulary-v1.1/github-vocabulary.json");

fn release() -> RuleSet {
    github_rule_set_for_named_release(RULES_RELEASE).unwrap()
}

fn generate(
    rules: &RuleSet,
    version: &Version,
    presentation: &[DisplayEntry],
) -> Result<Vec<u8>, Box<dyn Error>> {
    Ok(encode_jcs(&vocabulary(rules, version, presentation)?)?)
}

fn published() -> Value {
    serde_json::from_slice(PUBLISHED).unwrap()
}

#[test]
fn regenerates_github_vocabulary_v1() {
    assert_regenerates(&V1, "github-vocabulary-v1");
}

#[test]
fn regenerates_github_vocabulary_with_pre_reads_v1_1() {
    assert_regenerates(&V1_1, "github-vocabulary-v1.1");
}

fn assert_regenerates(version: &Version, directory: &str) {
    let bytes = generate(&release(), version, presentation::V1).unwrap();
    let generated_digest = policy_sha256(&bytes);
    let sums = format!("{generated_digest}  {FILE}\n");
    let out = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(directory);
    if env::var("CK_EMIT_GITHUB_VOCABULARY").as_deref() == Ok("1") {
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
    let v1 = vocabulary(&rules, &V1, presentation::V1).unwrap();
    let v1_1 = vocabulary(&rules, &V1_1, presentation::V1).unwrap();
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
        supports_github_action(ACTION, &v1, ACTION),
        "v1 still supports its original kind"
    );
    assert!(
        supports_github_action(ACTION, &v1_1, PRE_READ),
        "v1.1 supports its pre-read"
    );
    assert!(
        !supports_github_action(ACTION, &v1, PRE_READ),
        "v1 does not gain a pre-read"
    );
    assert!(
        !supports_github_action(ACTION, &"0".repeat(64), ACTION),
        "unknown digest is refused"
    );
}

#[test]
fn github_vocabulary_rejects_unknown_kinds_as_pre_reads() {
    let version = Version {
        pre_reads: &[("comment_edit", &["github.unknown"])],
        ..V1_1
    };
    let problem = generate(&release(), &version, presentation::V1)
        .unwrap_err()
        .to_string();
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
    let problem = generate(&release(), &V1_1, &presentation)
        .unwrap_err()
        .to_string();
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
        let problem = generate(&rules, &V1, &presentation)
            .unwrap_err()
            .to_string();
        assert!(problem.contains("equivalent kinds"), "{problem}");
        assert!(problem.contains("github.pulls.open"), "{problem}");
        assert!(problem.contains("github.pr.review_threads"), "{problem}");
    }
}
