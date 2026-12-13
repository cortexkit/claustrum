use std::{env, fs, path::Path};

use serde_json::{json, Value};

use super::*;

const FILE: &str = "github-vocabulary.json";
const PUBLISHED: &[u8] =
    include_bytes!("../../../../../test-vectors/github-vocabulary-v1/github-vocabulary.json");
const SUMS: &str = include_str!("../../../../../test-vectors/github-vocabulary-v1/SHA256SUMS");

fn release() -> RuleSet {
    github_rule_set_for_named_release(RULES_RELEASE).unwrap()
}

fn generate(
    rules: &RuleSet,
    presentation: &[(&str, &'static str, Effect)],
) -> Result<Vec<u8>, Box<dyn Error>> {
    Ok(encode_jcs(&vocabulary(rules, presentation)?)?)
}

fn published() -> Value {
    serde_json::from_slice(PUBLISHED).unwrap()
}

#[test]
fn regenerates_github_vocabulary_v1() {
    let bytes = generate(&release(), presentation::V1).unwrap();
    let generated_digest = policy_sha256(&bytes);
    let sums = format!("{generated_digest}  {FILE}\n");
    if env::var("CK_EMIT_GITHUB_VOCABULARY").as_deref() == Ok("1") {
        let out =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/github-vocabulary-v1");
        fs::write(out.join(FILE), bytes).unwrap();
        fs::write(out.join("SHA256SUMS"), sums).unwrap();
        return;
    }
    assert!(
        bytes == PUBLISHED,
        "regenerated vocabulary SHA-256 {generated_digest} differs from published {}",
        policy_sha256(PUBLISHED)
    );
    assert_eq!(sums, SUMS);
}

#[test]
fn published_github_action_digests_resolve_the_kind_definitions() {
    let vocabulary = published();
    assert_eq!(encode_jcs(&vocabulary).unwrap(), PUBLISHED);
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
        let problem = generate(&rules, &presentation).unwrap_err().to_string();
        assert!(problem.contains("equivalent kinds"), "{problem}");
        assert!(problem.contains("github.pulls.open"), "{problem}");
        assert!(problem.contains("github.pr.review_threads"), "{problem}");
    }
}
