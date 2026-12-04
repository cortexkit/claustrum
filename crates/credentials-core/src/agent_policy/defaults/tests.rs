use super::{
    github_default_rule_set, github_rule_set_for_named_release, github_rule_set_for_release,
    GITHUB_DEFAULT_RELEASE, GITHUB_DEFAULT_SHA256, GITHUB_RELEASES,
};
use crate::agent_policy::{
    canonical_bytes, policy_sha256, Approval, Class, Constraints, Identity, PolicyError, Request,
    RuleSet,
};

const GITHUB_DEFAULT_BYTES: &[u8] = include_bytes!("../../../policy-defaults/github.json");

#[test]
fn github_release_artifact_sha256_is_pinned() {
    let mut keys = std::collections::BTreeSet::new();
    for entry in GITHUB_RELEASES {
        assert!(
            keys.insert((entry.release, entry.sha256)),
            "duplicate default key"
        );
        assert_eq!(
            policy_sha256(entry.bytes),
            entry.sha256,
            "{}",
            entry.release
        );
        let rules = github_rule_set_for_release(entry.release, entry.sha256).unwrap();
        let mut object = serde_json::to_value(&rules).unwrap();
        object.as_object_mut().unwrap().remove("source").unwrap();
        assert_eq!(
            canonical_bytes(&object).unwrap(),
            entry.bytes,
            "{}",
            entry.release
        );
    }
    assert_eq!(policy_sha256(GITHUB_DEFAULT_BYTES), GITHUB_DEFAULT_SHA256);
    assert!(keys.contains(&(GITHUB_DEFAULT_RELEASE, GITHUB_DEFAULT_SHA256)));
}

#[test]
fn github_default_source_identifies_the_exact_source_free_bytes() {
    let rules = github_default_rule_set().unwrap();
    let mut object = serde_json::to_value(&rules).unwrap();
    object.as_object_mut().unwrap().remove("source").unwrap();
    assert_eq!(canonical_bytes(&object).unwrap(), GITHUB_DEFAULT_BYTES);
    assert_eq!(rules.source.release, "cortexkit-defaults-2026.12.4");
    assert_eq!(rules.source.sha256, policy_sha256(GITHUB_DEFAULT_BYTES));
}

#[test]
fn github_default_passes_model_checks_and_only_allows_unprompted_reads_and_speech() {
    let rules = github_default_rule_set().unwrap();
    assert_eq!(rules.rule_set, "github");
    assert_eq!(rules.revision, 7);
    assert_eq!(rules.extractor, "github-rest-graphql/v1");
    assert_eq!(rules.hosts, ["api.github.com", "uploads.github.com"]);
    assert!(rules.redirect_hosts.is_empty());
    assert_eq!(rules.kinds.len(), 56);
    for kind in &rules.kinds {
        assert!(
            matches!(kind.class, Class::Read | Class::Speech),
            "{}",
            kind.kind
        );
        assert_eq!(kind.approval, Approval::None, "{}", kind.kind);
        assert_eq!(kind.identity, Identity::Agent, "{}", kind.kind);
        let permissions = &kind.credential.as_ref().unwrap().github_permissions;
        assert!(
            permissions.values().all(|level| level != "admin"),
            "{}",
            kind.kind
        );
        if kind.class == Class::Read {
            assert!(
                permissions.values().all(|level| level == "read"),
                "{}",
                kind.kind
            );
        }
    }
    for action in &rules.actions {
        assert_eq!(
            action.requirements(&rules).unwrap(),
            (Class::Speech, Approval::None)
        );
    }
}

#[test]
fn github_default_numbered_issue_requests_cover_pull_requests() {
    let rules = github_default_rule_set().unwrap();
    let mut mismatches = Vec::new();
    for kind in &rules.kinds {
        // GitHub's numbered issue endpoints also accept pull request numbers.
        if !kind.requests.iter().any(|request| {
            matches!(request, Request::Rest(rest) if rest.path.contains("/issues/{number}"))
        }) {
            continue;
        }
        let levels = kind.credential.as_ref().map(|credential| {
            let permissions = &credential.github_permissions;
            (permissions.get("issues"), permissions.get("pull_requests"))
        });
        if !matches!(levels, Some((Some(issues), Some(pull_requests))) if issues == pull_requests) {
            mismatches.push((&kind.kind, levels));
        }
    }
    assert!(
        mismatches.is_empty(),
        "numbered issue kinds must grant the same level for issues and pull_requests: {mismatches:?}"
    );
}

#[test]
fn github_default_pull_request_ref_writes_grant_contents_read() {
    let rules = github_default_rule_set().unwrap();
    let mut matched = 0;
    let mut mismatches = Vec::new();
    for kind in &rules.kinds {
        // GitHub checks whether the app token can read the refs on private repos.
        if !kind.requests.iter().any(|request| {
            let Request::Rest(rest) = request else {
                return false;
            };
            matches!(
                (rest.method.as_str(), rest.path.as_str()),
                ("POST", "/repos/{owner}/{repo}/pulls")
                    | ("PATCH", "/repos/{owner}/{repo}/pulls/{number}")
                    | ("POST", "/repos/{owner}/{repo}/stacks")
                    | ("POST", "/repos/{owner}/{repo}/stacks/{number}/add")
            )
        }) {
            continue;
        }
        matched += 1;
        let contents = kind
            .credential
            .as_ref()
            .and_then(|credential| credential.github_permissions.get("contents"));
        if contents.map(String::as_str) != Some("read") {
            mismatches.push((&kind.kind, contents));
        }
    }
    assert_eq!(
        matched, 4,
        "expected four kinds that write pull request refs"
    );
    assert!(
        mismatches.is_empty(),
        "pull request ref writes must grant contents: read: {mismatches:?}"
    );
}

#[test]
fn github_revision_two_only_appends_six_non_overlapping_reads() {
    let first = &GITHUB_RELEASES[0];
    let revision_one = github_rule_set_for_release(first.release, first.sha256).unwrap();
    let mut revision_two =
        github_rule_set_for_named_release("cortexkit-defaults-2026.11.2").unwrap();
    let appended = revision_two.kinds.split_off(revision_one.kinds.len());
    revision_two.revision = revision_one.revision;
    revision_two.source = revision_one.source.clone();
    assert_eq!(revision_two, revision_one);

    let expected: [(&str, &str, &[&str]); 6] = [
        (
            "github.issue_timeline.list",
            "issues/{number}/timeline",
            &["issues", "pull_requests"],
        ),
        (
            "github.commit.check_runs",
            "commits/{name}/check-runs",
            &["checks"],
        ),
        (
            "github.commit.status",
            "commits/{name}/status",
            &["statuses"],
        ),
        (
            "github.git.matching_refs",
            "git/matching-refs/{ref*}",
            &["contents"],
        ),
        ("github.actions.run.get", "actions/runs/{id}", &["actions"]),
        (
            "github.actions.run.jobs",
            "actions/runs/{id}/jobs",
            &["actions"],
        ),
    ];
    assert_eq!(appended.len(), expected.len());
    for (kind, (name, suffix, permissions)) in appended.iter().zip(expected) {
        assert_eq!(kind.kind, name);
        assert_eq!(kind.class, Class::Read, "{name}");
        assert!(kind.ownership.is_none() && kind.consent.is_none(), "{name}");
        let actual_permissions = &kind.credential.as_ref().unwrap().github_permissions;
        assert_eq!(actual_permissions.len(), permissions.len(), "{name}");
        for permission in permissions {
            assert_eq!(actual_permissions[*permission], "read", "{name}");
        }
        let [Request::Rest(rest)] = kind.requests.as_slice() else {
            panic!("expected one REST request for {name}");
        };
        assert_eq!(rest.host, "api.github.com", "{name}");
        assert_eq!(rest.method, "GET", "{name}");
        assert_eq!(
            rest.path,
            format!("/repos/{{owner}}/{{repo}}/{suffix}"),
            "{name}"
        );
        assert!(rest.body.is_none(), "{name}");
        let query = (name == "github.issue_timeline.list").then(|| Constraints {
            optional: Some(vec!["page".into(), "per_page".into()]),
            ..Constraints::default()
        });
        assert_eq!(rest.query, query, "{name}");
    }
}

#[test]
fn github_revision_five_only_appends_six_non_overlapping_reads() {
    let revision_four = github_rule_set_for_named_release("cortexkit-defaults-2026.12").unwrap();
    // Load the whole release so the matcher checks the new requests against the existing ones.
    let mut revision_five =
        github_rule_set_for_named_release("cortexkit-defaults-2026.12.2").unwrap();
    assert_eq!(revision_five.revision, 5);
    let appended = revision_five.kinds.split_off(revision_four.kinds.len());
    revision_five.revision = revision_four.revision;
    revision_five.source = revision_four.source.clone();
    assert_eq!(revision_five, revision_four);

    let expected = [
        (
            "github.actions.run.attempt_jobs",
            "actions/runs/{id}/attempts/{number}/jobs",
        ),
        ("github.actions.runs.list", "actions/runs"),
        (
            "github.actions.run.artifacts",
            "actions/runs/{id}/artifacts",
        ),
        ("github.actions.workflows.list", "actions/workflows"),
        ("github.actions.workflow.get", "actions/workflows/{name}"),
        (
            "github.actions.workflow.runs",
            "actions/workflows/{name}/runs",
        ),
    ];
    assert_eq!(appended.len(), expected.len());
    let permissions = [("actions".to_owned(), "read".to_owned())].into();
    for (kind, (name, suffix)) in appended.iter().zip(expected) {
        assert_eq!(kind.kind, name);
        assert_eq!(kind.class, Class::Read, "{name}");
        assert_eq!(kind.approval, Approval::None, "{name}");
        assert_eq!(kind.identity, Identity::Agent, "{name}");
        assert!(kind.ownership.is_none() && kind.consent.is_none(), "{name}");
        assert_eq!(
            kind.credential.as_ref().unwrap().github_permissions,
            permissions,
            "{name}"
        );
        let [Request::Rest(rest)] = kind.requests.as_slice() else {
            panic!("expected one REST request for {name}");
        };
        assert_eq!(rest.host, "api.github.com", "{name}");
        assert_eq!(rest.method, "GET", "{name}");
        assert_eq!(
            rest.path,
            format!("/repos/{{owner}}/{{repo}}/{suffix}"),
            "{name}"
        );
        assert!(rest.body.is_none() && rest.query.is_none(), "{name}");
    }
}

#[test]
fn github_revision_six_only_adds_the_pull_request_files_read() {
    let revision_five = github_rule_set_for_named_release("cortexkit-defaults-2026.12.2").unwrap();
    let mut revision_six =
        github_rule_set_for_named_release("cortexkit-defaults-2026.12.3").unwrap();
    assert_eq!(revision_six.revision, 6);
    let files_index = revision_six
        .kinds
        .iter()
        .position(|kind| kind.kind == "github.pull_request.files")
        .unwrap();
    assert_eq!(
        revision_six.kinds[files_index - 1].kind,
        "github.pull_request.get"
    );
    let files = revision_six.kinds.remove(files_index);
    revision_six.revision = revision_five.revision;
    revision_six.source = revision_five.source.clone();
    assert_eq!(revision_six, revision_five);

    assert_eq!(
        serde_json::to_value(files).unwrap(),
        serde_json::json!({
            "approval": "none",
            "class": "read",
            "consent": null,
            "credential": {"github_permissions": {"contents": "read", "pull_requests": "read"}},
            "identity": "agent",
            "kind": "github.pull_request.files",
            "ownership": null,
            "requests": [{"rest": {
                "host": "api.github.com",
                "method": "GET",
                "path": "/repos/{owner}/{repo}/pulls/{number}/files",
                "query": {"optional": ["page", "per_page"]},
            }}],
        })
    );
}

#[test]
fn github_revision_six_rejects_a_template_overlapping_pull_request_files() {
    let mut rules = github_rule_set_for_named_release("cortexkit-defaults-2026.12.3").unwrap();
    let mut overlapping = rules
        .kinds
        .iter()
        .find(|kind| kind.kind == "github.pull_request.files")
        .unwrap()
        .clone();
    overlapping.kind = "github.pull_request.subresource".into();
    let [Request::Rest(rest)] = overlapping.requests.as_mut_slice() else {
        panic!("expected one REST request for github.pull_request.files");
    };
    rest.path = "/repos/{owner}/{repo}/pulls/{number}/{name}".into();
    rules.kinds.push(overlapping);
    assert_eq!(
        RuleSet::parse_canonical(&canonical_bytes(&rules).unwrap()),
        Err(PolicyError::RequestOverlap)
    );
}

#[test]
fn github_revision_seven_only_adds_four_reads_and_relaxes_issue_comment_paging() {
    let revision_six = github_rule_set_for_named_release("cortexkit-defaults-2026.12.3").unwrap();
    let mut revision_seven =
        github_rule_set_for_named_release("cortexkit-defaults-2026.12.4").unwrap();
    assert_eq!(revision_seven.revision, 7);
    let appended = revision_seven.kinds.split_off(revision_six.kinds.len());

    let comments_index = revision_six
        .kinds
        .iter()
        .position(|kind| kind.kind == "github.issue_comments.list")
        .unwrap();
    let [Request::Rest(previous)] = revision_six.kinds[comments_index].requests.as_slice() else {
        panic!("expected one REST request for github.issue_comments.list in revision 6");
    };
    let [Request::Rest(comments)] = revision_seven.kinds[comments_index].requests.as_mut_slice()
    else {
        panic!("expected one REST request for github.issue_comments.list in revision 7");
    };
    let paging = Constraints {
        optional: Some(vec!["page".into(), "per_page".into()]),
        ..Constraints::default()
    };
    assert_eq!(comments.query.as_ref(), Some(&paging));
    comments.query.clone_from(&previous.query);
    revision_seven.revision = revision_six.revision;
    revision_seven.source = revision_six.source.clone();
    assert_eq!(revision_seven, revision_six);

    let expected: [(&str, &str, &[&str], Option<&Constraints>); 4] = [
        (
            "github.actions.caches.list",
            "actions/caches",
            &["actions"],
            None,
        ),
        (
            "github.actions.cache.usage",
            "actions/cache/usage",
            &["actions"],
            None,
        ),
        (
            "github.issue_events.list",
            "issues/{number}/events",
            &["issues", "pull_requests"],
            Some(&paging),
        ),
        (
            "github.pull_request.commits",
            "pulls/{number}/commits",
            &["contents", "pull_requests"],
            Some(&paging),
        ),
    ];
    assert_eq!(appended.len(), expected.len());
    for (kind, (name, suffix, permissions, query)) in appended.iter().zip(expected) {
        assert_eq!(kind.kind, name);
        assert_eq!(kind.class, Class::Read, "{name}");
        assert_eq!(kind.approval, Approval::None, "{name}");
        assert_eq!(kind.identity, Identity::Agent, "{name}");
        assert!(kind.ownership.is_none() && kind.consent.is_none(), "{name}");
        assert_eq!(
            kind.credential.as_ref().unwrap().github_permissions,
            permissions
                .iter()
                .map(|permission| ((*permission).to_owned(), "read".to_owned()))
                .collect(),
            "{name} permissions"
        );
        let [Request::Rest(rest)] = kind.requests.as_slice() else {
            panic!("expected one REST request for {name}");
        };
        assert_eq!(rest.host, "api.github.com", "{name}");
        assert_eq!(rest.method, "GET", "{name}");
        assert_eq!(
            rest.path,
            format!("/repos/{{owner}}/{{repo}}/{suffix}"),
            "{name}"
        );
        assert!(rest.body.is_none(), "{name}");
        assert_eq!(rest.query.as_ref(), query, "{name}");
    }
}

#[test]
fn github_revision_seven_rejects_a_template_overlapping_actions_cache_usage() {
    let mut rules = github_rule_set_for_named_release("cortexkit-defaults-2026.12.4").unwrap();
    let mut overlapping = rules
        .kinds
        .iter()
        .find(|kind| kind.kind == "github.actions.cache.usage")
        .unwrap()
        .clone();
    overlapping.kind = "github.actions.cache.subresource".into();
    let [Request::Rest(rest)] = overlapping.requests.as_mut_slice() else {
        panic!("expected one REST request for github.actions.cache.usage");
    };
    rest.path = "/repos/{owner}/{repo}/actions/cache/{name}".into();
    rules.kinds.push(overlapping);
    assert_eq!(
        RuleSet::parse_canonical(&canonical_bytes(&rules).unwrap()),
        Err(PolicyError::RequestOverlap)
    );
}

#[test]
fn github_default_actions_match_the_ordered_plexus_catalog_transcription() {
    // Plexus's request kinds and their ordered write legs, typed from the same
    // catalog export named in defaults.rs and kept apart from the embedded JSON,
    // so an edit to the JSON alone fails here. The bool marks a conditional leg.
    type ExpectedAction = (&'static str, &'static [(&'static str, bool)]);
    let expected: [ExpectedAction; 21] = [
        ("comment", &[("add_issue_comment", false)]),
        ("comment_edit_last", &[("update_issue_comment", false)]),
        ("comment_edit", &[("update_issue_comment", false)]),
        ("pr_review", &[("add_pr_review", false)]),
        ("reaction", &[("add_reaction", false)]),
        ("issue_create", &[("create_issue", false)]),
        (
            "issue_edit",
            &[
                ("edit_issue", true),
                ("add_issue_labels", true),
                ("remove_issue_label", true),
                ("add_issue_assignees", true),
                ("remove_issue_assignees", true),
            ],
        ),
        ("pr_create", &[("create_pull_request", false)]),
        (
            "close",
            &[("add_issue_comment", true), ("close_issue", false)],
        ),
        (
            "reopen",
            &[("add_issue_comment", true), ("reopen_issue", false)],
        ),
        ("pr_ready", &[("mark_pull_request_ready", true)]),
        ("pr_draft", &[("convert_pull_request_to_draft", true)]),
        ("pr_enqueue", &[("enqueue_pull_request", true)]),
        ("pr_dequeue", &[("dequeue_pull_request", true)]),
        ("pr_edit", &[("edit_pull_request", false)]),
        ("review_reply", &[("reply_to_review_comment", false)]),
        ("resolve_thread", &[("resolve_review_thread", false)]),
        ("unresolve_thread", &[("unresolve_review_thread", false)]),
        ("stack_create", &[("create_pull_request_stack", false)]),
        ("stack_add", &[("add_to_pull_request_stack", false)]),
        ("stack_unstack", &[("unstack_pull_requests", false)]),
    ];

    let rules = github_default_rule_set().unwrap();
    assert_eq!(rules.actions.len(), expected.len());
    for (action, (name, legs)) in rules.actions.iter().zip(expected) {
        assert_eq!(action.action, name);
        let actual: Vec<_> = action
            .legs
            .iter()
            .map(|leg| (leg.kind.as_str(), leg.optional.unwrap_or(false)))
            .collect();
        assert_eq!(actual, legs, "{name}");
    }
}
