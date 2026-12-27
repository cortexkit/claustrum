use super::*;

const DELETE: &str = "github.group.delete_comments";
const REPO: &str = "example-org/demo";

#[tokio::test]
async fn only_the_new_group_allows_either_comment_deletion_in_its_repository() {
    use PolicyTokenError::{ActionDigestUnsupported, GrantNotInEffect};

    let f = token_fixture();
    let mut previous = grant_input(1);
    previous.rows[0].actions.clear();
    previous.rows[0].groups = serde_json::from_slice::<Value>(include_bytes!(
        "../../../../test-vectors/github-vocabulary-v1.5/github-vocabulary.json"
    ))
    .unwrap()["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|group| {
            let id = group["id"].as_str().unwrap();
            let digest = group["digest"].as_str().unwrap();
            DEFAULT_GITHUB_VOCABULARY
                .find_group(id, digest)
                .unwrap()
                .grant_group()
        })
        .collect();
    assert_eq!(previous.rows[0].groups.len(), 5);
    f.accept(previous, 20).await;
    let read = token_request(JOB_LOG, &action(JOB_LOG, "v1.1"), REPO);
    assert_token_allowed(&f, &read, 21);

    let document: Value = serde_json::from_slice(include_bytes!(
        "../../../../test-vectors/github-vocabulary-v1.6/github-vocabulary.json"
    ))
    .unwrap();
    let group = document["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["id"] == DELETE)
        .unwrap();
    let digest = group["digest"].as_str().unwrap();
    let actions = DEFAULT_GITHUB_VOCABULARY
        .group_actions(DELETE, digest)
        .unwrap();
    assert_eq!(actions.len(), 2);
    let cases = [
        ("delete_issue_comment", "github.issue_comment.get", "issues"),
        (
            "delete_review_comment",
            "github.review_comment.get",
            "pull_requests",
        ),
    ];
    for (action, (kind, _, _)) in actions.iter().zip(cases) {
        assert_token_refused(&f, &token_request(kind, action, REPO), 21, GrantNotInEffect);
    }
    let old_rows = f.list(None, 21);
    let mut next = grant_input(2);
    next.rows[0].actions.clear();
    next.rows[0].groups = vec![DEFAULT_GITHUB_VOCABULARY
        .find_group(DELETE, digest)
        .unwrap()
        .grant_group()];
    let target = f.accept(next, 22).await;
    for (i, (kind, lookup, permission)) in cases.into_iter().enumerate() {
        let action = &actions[i];
        let plan = assert_token_allowed(&f, &token_request(kind, action, REPO), 23);
        assert_eq!(plan.repositories, [REPO]);
        assert_eq!(
            plan.permissions,
            [(permission.into(), "write".into())].into()
        );
        for read in [lookup, "github.collaborator_permission.get"] {
            let plan = assert_token_allowed(&f, &token_request(read, action, REPO), 23);
            assert!(!plan.permissions.is_empty());
            assert!(plan.permissions.values().all(|level| level == "read"));
        }
        assert_token_refused(
            &f,
            &token_request(kind, &actions[1 - i], REPO),
            23,
            ActionDigestUnsupported,
        );
        assert_token_refused(
            &f,
            &token_request(kind, action, "example-org/other"),
            23,
            GrantNotInEffect,
        );
    }

    // Both actions must stop at the local removal, not when the second signed
    // cancellation arrives. An unrelated permission must survive both deliveries.
    let id = format!("{ROW_ID}#{DELETE}");
    assert_eq!(
        f.revoke_here(&id, Some(MACHINE), 24),
        json!({"outcome":"revoked"})
    );
    let check = |now| {
        for (action, (kind, _, _)) in actions.iter().zip(cases) {
            assert_token_refused(
                &f,
                &token_request(kind, action, REPO),
                now,
                GrantNotInEffect,
            );
        }
        assert_token_allowed(&f, &read, now);
        assert_eq!(f.list(None, now), old_rows);
    };
    check(24);
    let mut remaining = BTreeSet::from(["comment_delete", "review_comment_delete"]);
    for now in [25, 27] {
        let next = f
            .store
            .next_local_fleet_revoke(MACHINE, "")
            .unwrap()
            .unwrap();
        let cancel = &next.record_json["cancels"][0];
        assert_eq!(cancel["grant_id"], target.id);
        assert_eq!(cancel["row_key"], ROW_KEY);
        assert!(remaining.remove(cancel["action_id"].as_str().unwrap()));
        let bytes = f.sign_local_revoke(&Record::decode(&next.record).unwrap(), now);
        assert_eq!(
            f.deliver_local_revoke(&bytes, now + 1).await.unwrap(),
            applied()
        );
        assert_eq!(f.intent_state(&next.record_id), "signed");
        check((now + 1) as i64);
    }
    assert!(remaining.is_empty());
    assert!(f
        .store
        .next_local_fleet_revoke(MACHINE, "")
        .unwrap()
        .is_none());
}
