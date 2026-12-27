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

fn group_digest(group: &Value, digests: &BTreeMap<&str, &str>) -> String {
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
    policy_sha256(&encode_jcs(&input).unwrap())
}

#[test]
fn published_group_digests_resolve_member_action_pairs() {
    for published in [
        PUBLISHED_V1_2,
        PUBLISHED_V1_3,
        PUBLISHED_V1_4,
        PUBLISHED_V1_5,
        PUBLISHED_V1_6,
        PUBLISHED_V1_7,
    ] {
        let document: Value = serde_json::from_slice(published).unwrap();
        let digests = action_digests(&document);
        for group in document["groups"].as_array().unwrap() {
            assert_eq!(
                group["digest"],
                group_digest(group, &digests),
                "group digest for {}",
                group["id"]
            );
        }
    }
}

fn member_with_wrong_effect<'a>(
    group: &'a Value,
    action_effects: &BTreeMap<&str, &str>,
) -> Option<&'a str> {
    member_ids(group)
        .into_iter()
        .find(|id| action_effects.get(id).copied() != group["effect"].as_str())
}

#[test]
fn group_resolution_recomputes_the_digest_even_when_the_advertised_digest_is_unchanged() {
    let mut carried = CarriedGithubVocabulary::new(&[V1_2]);
    let document: Value = serde_json::from_slice(PUBLISHED_V1_2).unwrap();
    let published = document["groups"].as_array().unwrap().first().unwrap();
    let id = published["id"].as_str().unwrap();
    let digest = published["digest"].as_str().unwrap();
    assert!(carried.find_group(id, digest).is_some());

    let group = carried
        .groups
        .iter_mut()
        .find(|group| group.id == id)
        .unwrap();
    group.members.pop().unwrap();
    assert_eq!(group.digest, digest);
    assert!(carried.find_group(id, digest).is_none());
}

#[test]
fn published_groups_partition_actions_by_effect() {
    for published in [PUBLISHED_V1_2, PUBLISHED_V1_3, PUBLISHED_V1_4] {
        let document: Value = serde_json::from_slice(published).unwrap();
        let groups = document["groups"].as_array().unwrap();
        let expected = [
            ("github.group.change", "Change", "change"),
            ("github.group.read", "Read", "read"),
            ("github.group.send", "Send", "send"),
        ];
        assert_eq!(groups.len(), expected.len());
        let action_effects: BTreeMap<_, _> = presentation_pins(&document)
            .map(|(id, _, _, effect)| (id, effect))
            .collect();
        let mut remaining: BTreeSet<_> = action_effects.keys().copied().collect();
        for (group, (id, label, effect)) in groups.iter().zip(expected) {
            assert_eq!(group["id"], id);
            assert_eq!(group["label"], label);
            assert_eq!(group["effect"], effect);
            assert_eq!(
                member_with_wrong_effect(group, &action_effects),
                None,
                "{id}"
            );
            let members = member_ids(group);
            assert!(!members.is_empty(), "{id} is empty");
            assert!(members.windows(2).all(|pair| pair[0] < pair[1]), "{id}");
            for member in members {
                assert!(remaining.remove(member), "{member} repeated in {id}");
            }
        }
        assert!(remaining.is_empty(), "ungrouped actions: {remaining:?}");
    }
}

#[test]
fn group_effect_check_rejects_a_redigested_change_send_swap() {
    let document: Value = serde_json::from_slice(PUBLISHED_V1_2).unwrap();
    let digests = action_digests(&document);
    let action_effects = presentation_pins(&document)
        .map(|(id, _, _, effect)| (id, effect))
        .collect();
    let groups = document["groups"].as_array().unwrap();
    let group = |effect: &str| {
        groups
            .iter()
            .find(|group| group["effect"] == effect)
            .unwrap()
            .clone()
    };
    let (mut change, mut send) = (group("change"), group("send"));
    (change["members"][0], send["members"][0]) =
        (send["members"][0].clone(), change["members"][0].clone());

    for group in [&mut change, &mut send] {
        let swapped = group["members"][0].as_str().unwrap().to_owned();
        group["members"]
            .as_array_mut()
            .unwrap()
            .sort_unstable_by(|a, b| a.as_str().unwrap().cmp(b.as_str().unwrap()));
        let digest = group_digest(group, &digests);
        assert_ne!(group["digest"], digest);
        group["digest"] = json!(digest);
        assert_eq!(
            member_with_wrong_effect(group, &action_effects),
            Some(swapped.as_str())
        );
    }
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
fn published_v1_3_only_adds_the_fallback_read() {
    const ADDED: &str = "github.repo.read_other";
    let mut previous: Value = serde_json::from_slice(PUBLISHED_V1_2).unwrap();
    let mut current: Value = serde_json::from_slice(PUBLISHED_V1_3).unwrap();
    for (document, kind, release) in [
        (&mut previous, "v1.2", "2026.12.6"),
        (&mut current, "v1.3", "2026.12.7"),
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

    let mut take = |list: &str, key: &str| {
        let entries = current[list].as_array_mut().unwrap();
        let at = entries.iter().position(|entry| entry[key] == ADDED);
        entries.remove(at.unwrap())
    };
    let kind = take("kinds", "kind");
    assert_eq!(kind["fallback"], true);
    let action = take("actions", "id");
    assert_eq!(action["label"], "Read other information in the repository");
    assert_eq!(action["effect"], "read");
    assert_eq!(action["definition"], json!([ADDED]));

    let find = |document: &mut Value| {
        let groups = document["groups"].as_array_mut().unwrap();
        let at = groups.iter().position(|g| g["id"] == "github.group.read");
        groups.remove(at.unwrap())
    };
    let (read_before, read_after) = (find(&mut previous), find(&mut current));
    assert_ne!(read_after["digest"], read_before["digest"]);
    let mut members = member_ids(&read_after);
    members.retain(|id| *id != ADDED);
    assert_eq!(members, member_ids(&read_before));

    // Every remaining kind, action and group, including Change and Send, is unchanged.
    assert!(previous == current);
}

#[test]
fn v1_2_carry_pin_keeps_the_published_version() {
    assert!(
        CARRIED_VERSIONS
            .iter()
            .any(|version| version.kind == "github-vocabulary/v1.2"),
        "dropping v1.2 would stop every grant that names its groups from resolving"
    );
}

fn published_pairs(bytes: &[u8]) -> Vec<(String, String)> {
    let document: Value = serde_json::from_slice(bytes).unwrap();
    document["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|group| {
            (
                group["id"].as_str().unwrap().to_owned(),
                group["digest"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[test]
fn github_policy_migration_offers_only_read_change_and_send() {
    for version in [V1_3.kind, V1_4.kind, V1_5.kind, V1_6.kind, V1_7.kind] {
        assert!(
            CARRIED_VERSIONS
                .iter()
                .any(|carried| carried.kind == version),
            "dropping {version} would stop every migrated grant row from resolving"
        );
    }
    let published = published_pairs(PUBLISHED_V1_4);
    // v1.4 adds no action, so its group digests equal v1.3's: v1.3 grants stay in effect.
    assert_eq!(published_pairs(PUBLISHED_V1_3), published);
    let offered: Vec<_> = DEFAULT_GITHUB_VOCABULARY
        .migration_groups()
        .map(|group| (group.id.to_owned(), group.digest.clone()))
        .collect();
    assert_eq!(offered, published);
}

#[test]
fn github_first_card_offers_only_groups_that_the_installation_can_use() {
    let offered = |permissions: Value| -> BTreeSet<(String, String)> {
        DEFAULT_GITHUB_VOCABULARY
            .first_card_groups(&serde_json::from_value(permissions).unwrap())
            .into_iter()
            .map(|group| (group.id, group.digest))
            .collect()
    };
    let three: BTreeSet<_> = published_pairs(PUBLISHED_V1_4).into_iter().collect();
    let five: BTreeSet<_> = published_pairs(PUBLISHED_V1_5).into_iter().collect();
    assert_eq!((three.len(), five.len()), (3, 5));
    // Read, Change and Send are always offered. The two workflow groups need
    // Actions write. Comment deletion is independent of those two groups.
    assert_eq!(offered(json!({})), three);
    assert_eq!(offered(json!({"actions":"read", "issues":"write"})), three);
    assert_eq!(offered(json!({"actions":"write"})), five);
    assert_eq!(offered(json!({"actions":"admin"})), five);
    let six: BTreeSet<_> = published_pairs(PUBLISHED_V1_6).into_iter().collect();
    assert_eq!(six.len(), 6);
    let seven: BTreeSet<_> = published_pairs(PUBLISHED_V1_7).into_iter().collect();
    assert_eq!(seven.len(), 7);
    let labels: Vec<_> = seven.difference(&six).cloned().collect();
    assert_eq!(labels.len(), 1);
    assert_eq!(labels[0].0, "github.group.label_issues");
    assert_eq!(
        offered(json!({
            "actions":"write", "issues":"write", "pull_requests":"write", "metadata":"read"
        })),
        seven
    );
    let mut without_runs = three;
    without_runs.extend(labels);
    assert_eq!(
        offered(json!({"issues":"write", "pull_requests":"read"})),
        without_runs
    );
    without_runs.extend(six.difference(&five).cloned());
    assert_eq!(
        offered(json!({
            "issues":"write", "pull_requests":"write", "metadata":"read"
        })),
        without_runs
    );
}

#[test]
fn labels_are_a_separate_permission_and_keep_all_existing_definitions() {
    let old: Value = serde_json::from_slice(PUBLISHED_V1_6).unwrap();
    let new: Value = serde_json::from_slice(PUBLISHED_V1_7).unwrap();
    for (name, added) in [("kinds", 3), ("actions", 1), ("groups", 1)] {
        let before = old[name].as_array().unwrap();
        let after = new[name].as_array().unwrap();
        assert_eq!(after.len(), before.len() + added);
        for item in before {
            assert!(after.contains(item), "changed {name}: {item}");
        }
    }
    let (id, digest) = published_pairs(PUBLISHED_V1_7)
        .into_iter()
        .find(|(id, _)| id == "github.group.label_issues")
        .unwrap();
    let carried = &*DEFAULT_GITHUB_VOCABULARY;
    let group = carried.find_group(&id, &digest).unwrap();
    assert_eq!(group.label, "Set labels on other people's issues");
    assert_eq!(group.effect, Effect::Change);
    let actions = carried.group_actions(&id, &digest).unwrap();
    assert_eq!(actions.len(), 1);
    let action = &actions[0];
    assert_eq!(action.id, "issue_label");
    assert_eq!(action.label, "Set labels on another person's issue");
    assert_eq!(action.effect, Effect::Change);
    let definition = carried
        .find("issue_label", &action.definition_digest)
        .unwrap();
    assert_eq!(
        definition.definition,
        BTreeSet::from([
            "add_labels_to_issue",
            "remove_labels_from_issue",
            "github.issue.get",
            "github.label.list",
        ])
    );
    for (id, field) in [
        ("add_labels_to_issue", "addLabelsToLabelable"),
        ("remove_labels_from_issue", "removeLabelsFromLabelable"),
    ] {
        let kind = release_kind(id).unwrap();
        assert_eq!(kind.class, Class::Speech);
        assert_eq!(
            serde_json::to_value(kind.agent_permissions()).unwrap(),
            json!({"issues":"write"})
        );
        assert_eq!(
            serde_json::to_value(&kind.ownership).unwrap(),
            json!({"check":"issue_in_repository", "reads":["github.issue.get", "github.label.list"]})
        );
        assert_eq!(kind.requests.len(), 1);
        let Request::Graphql(request) = &kind.requests[0] else {
            panic!("a label write must use existing IDs, not label names");
        };
        assert_eq!(request.fields, [field]);
        assert_eq!(serde_json::to_value(request.operation).unwrap(), "mutation");
        assert!(request.arguments.is_none());
    }
    let list = release_kind("github.label.list").unwrap();
    assert_eq!(list.class, Class::Read);
    assert_eq!(
        serde_json::to_value(list.agent_permissions()).unwrap(),
        json!({"issues":"read"})
    );
    assert_eq!(list.requests.len(), 10);
    for (n, request) in list.requests.iter().enumerate() {
        assert_eq!(
            serde_json::to_value(request).unwrap(),
            json!({"rest":{
                "host":"api.github.com", "method":"GET", "path":"/repos/{owner}/{repo}/labels",
                "query":{"fixed":{"per_page":"100", "page":(n+1).to_string()}}
            }})
        );
    }
}

#[test]
fn deletion_keeps_every_earlier_definition_and_requires_both_writes() {
    let before: Value = serde_json::from_slice(PUBLISHED_V1_5).unwrap();
    let current: Value = serde_json::from_slice(PUBLISHED_V1_6).unwrap();
    for (field, extra) in [("kinds", 4), ("actions", 2), ("groups", 1)] {
        let old = before[field].as_array().unwrap();
        let new = current[field].as_array().unwrap();
        assert_eq!(new.len(), old.len() + extra);
        for entry in old {
            assert!(new.contains(entry), "changed {field}: {entry}");
        }
    }
    let carry = &*DEFAULT_GITHUB_VOCABULARY;
    let id = "github.group.delete_comments";
    let digest = published_pairs(PUBLISHED_V1_6)
        .into_iter()
        .find(|(name, _)| name == id)
        .unwrap()
        .1;
    let group = carry.find_group(id, &digest).unwrap();
    assert_eq!(group.effect, Effect::Change);
    assert_eq!(group.label, "Delete harmful comments from strangers");
    let actions = carry.group_actions(id, &digest).unwrap();
    assert_eq!(actions.len(), 2);
    let old = CarriedGithubVocabulary::new(&[V1_5]);
    assert!(old.find_group(id, &digest).is_none());
    for (index, action, kind, read, path, permission) in [
        (
            0,
            "comment_delete",
            "delete_issue_comment",
            "github.issue_comment.get",
            "issues",
            "issues",
        ),
        (
            1,
            "review_comment_delete",
            "delete_review_comment",
            "github.review_comment.get",
            "pulls",
            "pull_requests",
        ),
    ] {
        let role = "github.collaborator_permission.get";
        assert_eq!(actions[index].id, action);
        let digest = &actions[index].definition_digest;
        assert!(old.find(action, digest).is_none());
        let definition = &carry.find(action, digest).unwrap().definition;
        assert_eq!(definition, &BTreeSet::from([kind, read, role]));
        let write = release_kind(kind).unwrap();
        let ownership = write.ownership.as_ref().unwrap();
        assert_eq!(ownership.reads, [read, role]);
        assert_eq!(
            serde_json::to_value(ownership.check).unwrap(),
            "strangers_comment"
        );
        assert_eq!(write.class, Class::Speech);
        let write_path = format!("/repos/{{owner}}/{{repo}}/{path}/comments/{{id}}");
        assert_eq!(
            serde_json::to_value(&write.requests).unwrap(),
            json!([{"rest":{
                "method":"DELETE", "host":"api.github.com", "path": write_path, "query":{}, "body":{}
            }}])
        );
        assert_eq!(
            serde_json::to_value(write.agent_permissions()).unwrap(),
            json!({(permission):"write"})
        );
        for (lookup, expected) in [
            (read, write_path.as_str()),
            (
                role,
                "/repos/{owner}/{repo}/collaborators/{name}/permission",
            ),
        ] {
            let step = release_kind(lookup).unwrap();
            assert_eq!(step.class, Class::Read);
            assert_eq!(
                serde_json::to_value(&step.requests).unwrap(),
                json!([{"rest":{
                    "method":"GET", "host":"api.github.com", "path":expected, "query":{}
                }}])
            );
        }
    }
    let mut permissions: BTreeMap<String, String> = serde_json::from_value(json!({
        "issues":"write", "pull_requests":"write", "metadata":"read"
    }))
    .unwrap();
    assert!(carry.group_is_usable(group, &permissions));
    for permission in ["issues", "pull_requests", "metadata"] {
        let level = permissions.remove(permission).unwrap();
        assert!(!carry.group_is_usable(group, &permissions));
        permissions.insert(permission.into(), level);
    }
}

#[test]
fn github_vocabulary_v1_5_workflow_groups_resolve_separately() {
    let carry = &*DEFAULT_GITHUB_VOCABULARY;
    let rules = release_for(&V1_5);
    let compiled = vocabulary(&rules, &V1_5).unwrap();
    for (id, label, expected) in [
        (
            "github.group.test_runs",
            "Cancel and repeat test runs",
            &[
                "github.actions.job.rerun",
                "github.actions.run.cancel",
                "github.actions.run.force_cancel",
                "github.actions.run.rerun",
                "github.actions.run.rerun_failed",
            ][..],
        ),
        (
            "github.group.start_runs",
            "Start test runs and releases",
            &["github.actions.workflow.dispatch"][..],
        ),
    ] {
        let group = compiled.groups.iter().find(|group| group.id == id).unwrap();
        assert_eq!(
            carry.check_group_display(id, &group.digest, label, "send"),
            GithubActionSupport::Matched
        );
        let actions = carry.group_actions(id, &group.digest).unwrap();
        let ids: Vec<_> = actions.iter().map(|action| action.id.as_str()).collect();
        assert_eq!(ids, expected, "members of {id}");
    }
}

#[test]
fn v1_2_carry_pin_freezes_every_member_definition_digest() {
    let document: Value = serde_json::from_slice(PUBLISHED_V1_2).unwrap();
    let digests = action_digests(&document);
    let carried = CarriedGithubVocabulary::new(&[V1_2]);
    for group in document["groups"].as_array().unwrap() {
        let id = group["id"].as_str().unwrap();
        let resolved = carried.groups.iter().find(|group| group.id == id).unwrap();
        let members = member_ids(group);
        assert_eq!(
            resolved.members.len(),
            members.len(),
            "member count for {id}"
        );
        for (member, expected) in resolved.members.iter().zip(members) {
            assert_eq!(member.id, expected, "member ID in {id}");
            assert_eq!(
                member.definition_digest, digests[expected],
                "digest for {expected} in {id} changed; issue a new vocabulary version"
            );
        }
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
        for member in member_ids(group) {
            assert!(carried.group_contains_action(id, digest, member, digests[member]));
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
