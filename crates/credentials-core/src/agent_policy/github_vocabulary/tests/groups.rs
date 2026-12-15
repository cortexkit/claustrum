use super::*;

fn action_digests(document: &Value) -> BTreeMap<&str, &str> {
    presentation_pins(document)
        .map(|(id, digest, ..)| (id, digest))
        .collect()
}

fn member_ids(group: &Value) -> Vec<&str> {
    group["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|member| member.as_str().unwrap())
        .collect()
}

#[test]
fn published_group_digests_resolve_member_action_pairs() {
    let document: Value = serde_json::from_slice(PUBLISHED_V1_2).unwrap();
    let digests = action_digests(&document);
    for group in document["groups"].as_array().unwrap() {
        let mut ids = member_ids(group);
        ids.sort_unstable();
        let members: Vec<_> = ids
            .into_iter()
            .map(|id| json!({"id": id, "definition_digest": digests[id]}))
            .collect();
        let input = json!({
            "group": group["id"],
            "kind": "github-action-group/v1",
            "members": members,
        });
        assert_eq!(
            group["digest"],
            policy_sha256(&encode_jcs(&input).unwrap()),
            "group digest for {}",
            group["id"]
        );
    }
}

#[test]
fn published_groups_partition_actions_by_effect() {
    let document: Value = serde_json::from_slice(PUBLISHED_V1_2).unwrap();
    let groups = document["groups"].as_array().unwrap();
    let expected = [
        ("github.group.change", "Change", "change"),
        ("github.group.read", "Read", "read"),
        ("github.group.send", "Send", "send"),
    ];
    assert_eq!(groups.len(), expected.len());
    let mut remaining: BTreeMap<_, _> = presentation_pins(&document)
        .map(|(id, _, _, effect)| (id, effect))
        .collect();
    for (group, (id, label, effect)) in groups.iter().zip(expected) {
        assert_eq!(group["id"], id);
        assert_eq!(group["label"], label);
        assert_eq!(group["effect"], effect);
        let members = member_ids(group);
        assert!(!members.is_empty(), "{id} is empty");
        assert!(members.windows(2).all(|pair| pair[0] < pair[1]), "{id}");
        for member in members {
            assert_eq!(remaining.remove(member), Some(effect), "{member} in {id}");
        }
    }
    assert!(remaining.is_empty(), "ungrouped actions: {remaining:?}");
}

#[test]
fn published_v1_2_preserves_all_v1_1_values_except_kind() {
    let mut previous: Value = serde_json::from_slice(PUBLISHED_V1_1).unwrap();
    let mut current: Value = serde_json::from_slice(PUBLISHED_V1_2).unwrap();
    let previous = previous.as_object_mut().unwrap();
    let current = current.as_object_mut().unwrap();
    assert_eq!(previous.remove("kind").unwrap(), "github-vocabulary/v1.1");
    assert_eq!(current.remove("kind").unwrap(), "github-vocabulary/v1.2");
    assert!(current.remove("groups").is_some());
    assert_eq!(current.len(), previous.len());
    for (key, value) in previous {
        assert!(current.get(key) == Some(value), "changed field {key}");
    }
}

#[test]
fn carried_groups_resolve_the_published_members_and_display() {
    let document: Value = serde_json::from_slice(PUBLISHED_V1_2).unwrap();
    let digests = action_digests(&document);
    let carried = &DEFAULT_GITHUB_VOCABULARY;
    for group in document["groups"].as_array().unwrap() {
        let text = |field| group[field].as_str().unwrap();
        let (id, digest) = (text("id"), text("digest"));
        let resolved = carried.find_group(id, digest).unwrap();
        assert_eq!(resolved.effect.as_str(), text("effect"));
        assert_eq!(
            resolved
                .members
                .iter()
                .map(|m| (m.id, m.definition_digest.as_str()))
                .collect::<Vec<_>>(),
            member_ids(group)
                .into_iter()
                .map(|member| (member, digests[member]))
                .collect::<Vec<_>>()
        );
        for member in &resolved.members {
            assert!(carried.group_contains_action(
                id,
                digest,
                member.id,
                &member.definition_digest
            ));
        }
        assert_eq!(
            carried.check_group_display(id, digest, text("label"), text("effect")),
            GithubActionSupport::Matched
        );
    }
    let only_v1_2 = CarriedGithubVocabulary::new(&[V1_2]);
    assert!(only_v1_2.supports_kind(JOB_LOG, digests[JOB_LOG], JOB_GET));
}

#[test]
fn carried_groups_reject_unknown_pairs_wrong_display_and_nonmembers() {
    const READ: &str = "github.group.read";
    const CHANGE: &str = "github.group.change";
    let document: Value = serde_json::from_slice(PUBLISHED_V1_2).unwrap();
    let group_digest = |id| {
        document["groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|group| group["id"].as_str() == Some(id))
            .unwrap()["digest"]
            .as_str()
            .unwrap()
    };
    let read = group_digest(READ);
    let change = group_digest(CHANGE);
    let wrong = "0".repeat(64);
    let carried = &DEFAULT_GITHUB_VOCABULARY;
    let digests = action_digests(&document);
    for (id, digest) in [
        (READ, wrong.as_str()),
        ("github.group.unknown", read),
        (READ, change),
    ] {
        assert!(carried.find_group(id, digest).is_none());
        assert_eq!(
            carried.check_group_display(id, digest, "Read", "read"),
            GithubActionSupport::Unknown
        );
        assert!(!carried.group_contains_action(id, digest, JOB_LOG, digests[JOB_LOG]));
    }
    assert!(CarriedGithubVocabulary::new(&[V1, V1_1])
        .find_group(READ, read)
        .is_none());
    for (label, effect) in [("Wrong label", "read"), ("Read", "change")] {
        assert_eq!(
            carried.check_group_display(READ, read, label, effect),
            GithubActionSupport::DisplayMismatch
        );
    }
    assert!(!carried.group_contains_action(READ, read, "pr_draft", digests["pr_draft"]));
    let v1_document = published();
    let v1_job_log = action_digests(&v1_document)[JOB_LOG];
    assert_ne!(v1_job_log, digests[JOB_LOG]);
    assert!(!carried.group_contains_action(READ, read, JOB_LOG, v1_job_log));
}

#[test]
fn group_generation_rejects_an_action_effect_without_a_group() {
    let version = Version {
        groups: &[
            ("github.group.read", "Read", Effect::Read),
            ("github.group.send", "Send", Effect::Send),
        ],
        ..V1_2
    };
    let problem = generate(&release(), &version).unwrap_err().to_string();
    assert_eq!(problem, "unsupported group effect change for pr_dequeue");
}

#[test]
fn group_generation_rejects_an_empty_group() {
    let mut presentation = presentation::V1.to_vec();
    for (_, _, effect) in &mut presentation {
        if *effect == Effect::Change {
            *effect = Effect::Send;
        }
    }
    let version = Version {
        presentation: &presentation,
        ..V1_2
    };
    let problem = generate(&release(), &version).unwrap_err().to_string();
    assert_eq!(problem, "group github.group.change has no members");
}
