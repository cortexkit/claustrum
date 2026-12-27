use super::*;

const LABELS: &str = "github.group.label_issues";
const REPO: &str = "example-org/demo";

#[tokio::test]
async fn issue_labels_require_their_own_permission_in_the_bound_repository() {
    use PolicyTokenError::{ActionDigestUnsupported, GrantNotInEffect};

    let f = token_fixture();
    let mut previous = grant_input(1);
    previous.rows[0].actions.clear();
    let old: Value = serde_json::from_slice(include_bytes!(
        "../../../../test-vectors/github-vocabulary-v1.6/github-vocabulary.json"
    ))
    .unwrap();
    previous.rows[0].groups = old["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|group| {
            DEFAULT_GITHUB_VOCABULARY
                .find_group(
                    group["id"].as_str().unwrap(),
                    group["digest"].as_str().unwrap(),
                )
                .unwrap()
                .grant_group()
        })
        .collect();
    assert_eq!(previous.rows[0].groups.len(), 6);
    f.accept(previous, 20).await;
    let before = f.list(None, 21);
    let edit = action("issue_edit", "v1.1");
    let own = token_request("add_issue_labels", &edit, REPO);
    assert_token_allowed(&f, &own, 21);

    let group = added_group(LABELS);
    let actions = DEFAULT_GITHUB_VOCABULARY
        .group_actions(LABELS, &group.digest)
        .unwrap();
    let [label] = actions.as_slice() else {
        panic!("expected one labeling action");
    };
    let kinds = [
        "github.issue.get",
        "github.label.list",
        "add_labels_to_issue",
        "remove_labels_from_issue",
    ];
    for kind in kinds {
        assert_token_refused(&f, &token_request(kind, label, REPO), 21, GrantNotInEffect);
    }
    let mut next = grant_input(2);
    next.rows[0].actions.clear();
    next.rows[0].groups = vec![group];
    let target = f.accept(next, 22).await;
    for kind in kinds {
        let plan = assert_token_allowed(&f, &token_request(kind, label, REPO), 23);
        assert_eq!(plan.repositories, [REPO]);
        if kind.starts_with("github.") {
            assert_eq!(plan.permissions["issues"], "read");
            assert!(plan.permissions.values().all(|value| value == "read"));
        } else {
            assert_eq!(plan.permissions, [("issues".into(), "write".into())].into());
            assert_token_refused(
                &f,
                &token_request(kind, &edit, REPO),
                23,
                ActionDigestUnsupported,
            );
        }
        assert_token_refused(
            &f,
            &token_request(kind, label, "example-org/other"),
            23,
            GrantNotInEffect,
        );
    }
    for kind in [
        "edit_issue",
        "add_issue_labels",
        "remove_issue_label",
        "add_issue_assignees",
        "close_issue",
        "node_repository",
    ] {
        assert_token_refused(
            &f,
            &token_request(kind, label, REPO),
            23,
            ActionDigestUnsupported,
        );
    }

    let id = format!("{ROW_ID}#{LABELS}");
    assert_eq!(
        f.revoke_here(&id, Some(MACHINE), 24),
        json!({"outcome":"revoked"})
    );
    let check = |now| {
        for kind in kinds {
            assert_token_refused(&f, &token_request(kind, label, REPO), now, GrantNotInEffect);
        }
        assert_token_allowed(&f, &own, now);
        assert_eq!(f.list(None, now), before);
    };
    check(24);
    let next = f
        .store
        .next_local_fleet_revoke(MACHINE, "")
        .unwrap()
        .unwrap();
    assert_eq!(
        next.record_json["cancels"],
        json!([{
            "grant_id":target.id,"row_key":ROW_KEY,"action_id":"issue_label"
        }])
    );
    let bytes = f.sign_local_revoke(&Record::decode(&next.record).unwrap(), 25);
    assert_eq!(f.deliver_local_revoke(&bytes, 26).await.unwrap(), applied());
    check(27);
}
