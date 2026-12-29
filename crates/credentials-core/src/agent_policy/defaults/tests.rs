use super::{
    github_default_rule_set, github_rule_set_for_named_release, github_rule_set_for_release,
    GITHUB_DEFAULT_RELEASE, GITHUB_DEFAULT_SHA256, GITHUB_RELEASES,
};
use crate::agent_policy::{
    canonical_bytes, policy_sha256, Approval, Class, Constraints, Credential, Identity, Kind,
    PolicyError, Request, RestRequest, RuleSet,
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
    assert_eq!(rules.source.release, "cortexkit-defaults-2026.12.6");
    assert_eq!(rules.source.sha256, policy_sha256(GITHUB_DEFAULT_BYTES));
}

#[test]
fn github_default_passes_model_checks_and_only_allows_unprompted_reads_and_speech() {
    let rules = github_default_rule_set().unwrap();
    assert_eq!(rules.rule_set, "github");
    assert_eq!(rules.revision, 9);
    assert_eq!(rules.extractor, "github-rest-graphql/v1");
    assert_eq!(rules.hosts, ["api.github.com", "uploads.github.com"]);
    assert!(rules.redirect_hosts.is_empty());
    assert_eq!(rules.kinds.len(), 59);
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
fn github_revision_eight_only_adds_two_broad_token_reads() {
    let revision_seven = github_rule_set_for_named_release("cortexkit-defaults-2026.12.4").unwrap();
    let mut revision_eight =
        github_rule_set_for_named_release("cortexkit-defaults-2026.12.5").unwrap();
    assert_eq!(revision_eight.revision, 8);
    let appended = revision_eight.kinds.split_off(revision_seven.kinds.len());
    revision_eight.revision = revision_seven.revision;
    revision_eight.source = revision_seven.source.clone();
    assert_eq!(revision_eight, revision_seven);

    let expected: [(&str, &str); 2] = [
        ("github.commit.get", "commits/{name}"),
        (
            "github.workflow_file.get",
            "contents/.github/workflows/{name}",
        ),
    ];
    let permissions = [("contents".to_owned(), "read".to_owned())].into();
    assert_eq!(appended.len(), expected.len());
    for (kind, (name, suffix)) in appended.iter().zip(expected) {
        assert_eq!(kind.kind, name);
        assert_eq!(kind.class, Class::Read, "{name}");
        assert_eq!(kind.approval, Approval::None, "{name}");
        assert_eq!(kind.identity, Identity::Agent, "{name}");
        assert!(kind.ownership.is_none() && kind.consent.is_none(), "{name}");
        assert_eq!(
            kind.credential.as_ref().unwrap().github_permissions,
            permissions,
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
        assert!(rest.query.is_none(), "{name}");
    }
}

#[test]
fn github_revision_nine_only_adds_the_review_comments_list() {
    let revision_eight = github_rule_set_for_named_release("cortexkit-defaults-2026.12.5").unwrap();
    let mut revision_nine =
        github_rule_set_for_named_release("cortexkit-defaults-2026.12.6").unwrap();
    assert_eq!(revision_nine.revision, 9);
    assert_eq!(revision_nine.kinds.len(), revision_eight.kinds.len() + 1);
    let position = revision_nine
        .kinds
        .iter()
        .position(|kind| kind.kind == "github.pull_request.review_comments")
        .unwrap();
    let added = revision_nine.kinds.remove(position);
    // Revision 9 stores kinds in sorted order, so the remainder is compared
    // as a map rather than positionally: it must equal revision 8 exactly.
    let eight: std::collections::BTreeMap<_, _> = revision_eight
        .kinds
        .iter()
        .map(|kind| (kind.kind.as_str(), kind))
        .collect();
    let nine: std::collections::BTreeMap<_, _> = revision_nine
        .kinds
        .iter()
        .map(|kind| (kind.kind.as_str(), kind))
        .collect();
    assert_eq!(nine, eight);
    assert_eq!(revision_nine.actions, revision_eight.actions);
    assert_eq!(revision_nine.hosts, revision_eight.hosts);
    assert_eq!(revision_nine.redirect_hosts, revision_eight.redirect_hosts);
    assert_eq!(revision_nine.extractor, revision_eight.extractor);
    assert_eq!(revision_nine.rule_set, revision_eight.rule_set);

    assert_eq!(
        serde_json::to_value(added).unwrap(),
        serde_json::json!({
            "approval": "none",
            "class": "read",
            "consent": null,
            "credential": {"github_permissions": {"pull_requests": "read"}},
            "identity": "agent",
            "kind": "github.pull_request.review_comments",
            "ownership": null,
            "requests": [{"rest": {
                "host": "api.github.com",
                "method": "GET",
                "path": "/repos/{owner}/{repo}/pulls/{number}/comments",
                "query": {"optional": ["direction", "page", "per_page", "since", "sort"]},
            }}],
        })
    );
}

#[test]
fn github_revision_ten_only_adds_the_fallback_read() {
    let revision_nine = github_rule_set_for_named_release("cortexkit-defaults-2026.12.6").unwrap();
    let mut revision_ten =
        github_rule_set_for_named_release("cortexkit-defaults-2026.12.7").unwrap();
    assert_eq!(revision_ten.revision, 10);
    let position = revision_ten
        .kinds
        .iter()
        .position(|kind| kind.kind == "github.repo.read_other")
        .unwrap();
    let added = revision_ten.kinds.remove(position);
    revision_ten.revision = revision_nine.revision;
    revision_ten.source = revision_nine.source.clone();
    assert_eq!(revision_ten, revision_nine);
    assert_eq!(
        String::from_utf8(canonical_bytes(&added).unwrap()).unwrap(),
        concat!(
            r#"{"approval":"none","class":"read","consent":null,"#,
            r#""credential":{"github_permissions":{"actions":"read","checks":"read","#,
            r#""contents":"read","issues":"read","metadata":"read","#,
            r#""pull_requests":"read","statuses":"read"}},"fallback":true,"#,
            r#""identity":"agent","kind":"github.repo.read_other","ownership":null,"#,
            r#""requests":[{"rest":{"host":"api.github.com","method":"GET","#,
            r#""path":"/repos/{owner}/{repo}/{path*}"}}]}"#,
        )
    );
}

#[test]
fn github_fallback_mark_appears_from_revision_ten() {
    for entry in GITHUB_RELEASES {
        let marks = std::str::from_utf8(entry.bytes)
            .unwrap()
            .matches(r#""fallback""#)
            .count();
        let expected = usize::from(matches!(
            entry.release,
            "cortexkit-defaults-2026.12.7"
                | "cortexkit-defaults-2026.12.8"
                | "cortexkit-defaults-2026.12.9"
                | "cortexkit-defaults-2026.12.10"
                | "cortexkit-defaults-2026.12.11"
        ));
        assert_eq!(marks, expected, "{}", entry.release);
    }
}

const DENIED_KINDS_IN_REVISION_ELEVEN: [&str; 6] = [
    "github.denied.access",
    "github.denied.hooks",
    "github.denied.runners",
    "github.denied.secrets",
    "github.denied.security_findings",
    "github.denied.traffic",
];

#[test]
fn github_revision_twelve_only_adds_the_six_workflow_writes() {
    let previous = github_rule_set_for_named_release("cortexkit-defaults-2026.12.8").unwrap();
    let mut current = github_rule_set_for_named_release("cortexkit-defaults-2026.12.9").unwrap();
    assert_eq!((current.revision, current.kinds.len()), (12, 72));
    assert!(current
        .kinds
        .windows(2)
        .all(|pair| pair[0].kind < pair[1].kind));
    assert_eq!(
        github_default_rule_set().unwrap().source.release,
        "cortexkit-defaults-2026.12.6"
    );

    let rerun = Constraints {
        optional: Some(vec!["enable_debug_logging".into()]),
        ..Constraints::default()
    };
    let dispatch = Constraints {
        required: Some(vec!["ref".into()]),
        optional: Some(vec!["inputs".into(), "return_run_details".into()]),
        ..Constraints::default()
    };
    for (suffix, path, body) in [
        ("run.cancel", "runs/{id}/cancel", Constraints::default()),
        (
            "run.force_cancel",
            "runs/{id}/force-cancel",
            Constraints::default(),
        ),
        ("run.rerun", "runs/{id}/rerun", rerun.clone()),
        (
            "run.rerun_failed",
            "runs/{id}/rerun-failed-jobs",
            rerun.clone(),
        ),
        ("job.rerun", "jobs/{id}/rerun", rerun),
        ("workflow.dispatch", "workflows/{name}/dispatches", dispatch),
    ] {
        let name = format!("github.actions.{suffix}");
        let position = current
            .kinds
            .iter()
            .position(|kind| kind.kind == name)
            .unwrap();
        assert_eq!(
            current.kinds.remove(position),
            Kind {
                kind: name.clone(),
                class: Class::Speech,
                approval: Approval::None,
                identity: Identity::Agent,
                credential: Some(Credential {
                    github_permissions: [("actions".into(), "write".into())].into(),
                }),
                ownership: None,
                requests: vec![Request::Rest(Box::new(RestRequest {
                    method: "POST".into(),
                    host: "api.github.com".into(),
                    path: format!("/repos/{{owner}}/{{repo}}/actions/{path}"),
                    body: Some(body),
                    query: None,
                }))],
                consent: None,
                fallback: false,
            },
            "{name}"
        );
    }
    current.revision = previous.revision;
    current.source = previous.source.clone();
    assert_eq!(current, previous);
}

#[test]
fn github_revision_eleven_keeps_every_revision_ten_kind_byte_for_byte_and_adds_six_denied() {
    let revision_ten = github_rule_set_for_named_release("cortexkit-defaults-2026.12.7").unwrap();
    let mut revision_eleven =
        github_rule_set_for_named_release("cortexkit-defaults-2026.12.8").unwrap();
    assert_eq!(
        (revision_eleven.revision, revision_eleven.kinds.len()),
        (11, 66)
    );
    assert!(revision_eleven
        .kinds
        .windows(2)
        .all(|pair| pair[0].kind < pair[1].kind));

    let ten_bytes: std::collections::BTreeMap<_, _> = revision_ten
        .kinds
        .iter()
        .map(|kind| (kind.kind.as_str(), canonical_bytes(kind).unwrap()))
        .collect();
    let eleven_bytes: std::collections::BTreeMap<_, _> = revision_eleven
        .kinds
        .iter()
        .map(|kind| (kind.kind.as_str(), canonical_bytes(kind).unwrap()))
        .collect();
    for (name, bytes) in &ten_bytes {
        assert_eq!(eleven_bytes.get(name), Some(bytes), "kind {name} changed");
    }
    let added: Vec<_> = eleven_bytes
        .keys()
        .filter(|name| !ten_bytes.contains_key(**name))
        .copied()
        .collect();
    assert_eq!(added, DENIED_KINDS_IN_REVISION_ELEVEN);

    revision_eleven
        .kinds
        .retain(|kind| kind.class != Class::Denied);
    revision_eleven.revision = revision_ten.revision;
    revision_eleven.source = revision_ten.source.clone();
    assert_eq!(revision_eleven, revision_ten);

    let expected_paths: [(&str, &[&str]); 6] = [
        (
            "github.denied.access",
            &[
                "/repos/{owner}/{repo}/collaborators",
                "/repos/{owner}/{repo}/collaborators/{name}",
                "/repos/{owner}/{repo}/invitations",
                "/repos/{owner}/{repo}/keys",
                "/repos/{owner}/{repo}/keys/{path*}",
                "/repos/{owner}/{repo}/teams",
            ],
        ),
        (
            "github.denied.hooks",
            &[
                "/repos/{owner}/{repo}/hooks",
                "/repos/{owner}/{repo}/hooks/{path*}",
            ],
        ),
        (
            "github.denied.runners",
            &[
                "/repos/{owner}/{repo}/actions/runners",
                "/repos/{owner}/{repo}/actions/runners/{path*}",
            ],
        ),
        (
            "github.denied.secrets",
            &[
                "/repos/{owner}/{repo}/actions/secrets",
                "/repos/{owner}/{repo}/actions/secrets/{path*}",
                "/repos/{owner}/{repo}/actions/organization-secrets",
                "/repos/{owner}/{repo}/actions/variables",
                "/repos/{owner}/{repo}/actions/variables/{path*}",
                "/repos/{owner}/{repo}/actions/organization-variables",
                "/repos/{owner}/{repo}/dependabot/secrets",
                "/repos/{owner}/{repo}/dependabot/secrets/{path*}",
                "/repos/{owner}/{repo}/codespaces/secrets",
                "/repos/{owner}/{repo}/codespaces/secrets/{path*}",
                "/repos/{owner}/{repo}/environments",
                "/repos/{owner}/{repo}/environments/{path*}",
            ],
        ),
        (
            "github.denied.security_findings",
            &[
                "/repos/{owner}/{repo}/secret-scanning/{path*}",
                "/repos/{owner}/{repo}/code-scanning/{path*}",
                "/repos/{owner}/{repo}/dependabot/alerts",
                "/repos/{owner}/{repo}/dependabot/alerts/{path*}",
                "/repos/{owner}/{repo}/security-advisories",
                "/repos/{owner}/{repo}/security-advisories/{path*}",
                "/repos/{owner}/{repo}/vulnerability-alerts",
                "/repos/{owner}/{repo}/private-vulnerability-reporting",
            ],
        ),
        (
            "github.denied.traffic",
            &["/repos/{owner}/{repo}/traffic/{path*}"],
        ),
    ];
    let revision_ten_again =
        github_rule_set_for_named_release("cortexkit-defaults-2026.12.7").unwrap();
    let eleven = github_rule_set_for_named_release("cortexkit-defaults-2026.12.8").unwrap();
    for (name, paths) in expected_paths {
        assert!(
            revision_ten_again.kind(name).is_none(),
            "{name} is new in revision 11"
        );
        let kind = Kind {
            kind: name.to_owned(),
            class: Class::Denied,
            approval: Approval::None,
            identity: Identity::Agent,
            credential: None,
            ownership: None,
            requests: paths
                .iter()
                .map(|path| {
                    Request::Rest(Box::new(RestRequest {
                        method: "GET".to_owned(),
                        host: "api.github.com".to_owned(),
                        path: (*path).to_owned(),
                        body: None,
                        query: None,
                    }))
                })
                .collect(),
            consent: None,
            fallback: false,
        };
        assert_eq!(eleven.kind(name), Some(&kind), "{name}");
    }
}

/// The vault itself never matches a request path to a kind: callers name the
/// kind. These tests therefore check template fits with `kinds_fitting` (the
/// signer's overlap rule against a concrete GET probe) and apply the readers'
/// rule: a fitting denied kind refuses before sending, even when the fallback fits.
#[test]
fn github_revision_eleven_denied_paths_are_refused_whatever_the_query() {
    let rules = github_rule_set_for_named_release("cortexkit-defaults-2026.12.8").unwrap();
    let undeclared_query = || Constraints {
        required: Some(vec!["unexpected_param".to_owned()]),
        ..Constraints::default()
    };
    let mut checked_paths = 0;
    for name in DENIED_KINDS_IN_REVISION_ELEVEN {
        let kind = rules.kind(name).unwrap();
        assert_eq!(kind.class, Class::Denied);
        for request in &kind.requests {
            let Request::Rest(rest) = request else {
                panic!("denied kind {name} has a non-REST request");
            };
            let suffix = rest
                .path
                .strip_prefix("/repos/{owner}/{repo}/")
                .expect("denied path under the repository");
            let concrete_tails = if suffix.contains("{path*}") {
                vec![
                    suffix.replace("{path*}", "one"),
                    suffix.replace("{path*}", "one/two"),
                    suffix.replace("{path*}", "one/two/three/four"),
                ]
            } else {
                vec![suffix.to_owned()]
            };
            for tail in concrete_tails {
                let path = format!("/repos/o/r/{}", tail.replace("{name}", "octocat"));
                for query in [None, Some(undeclared_query())] {
                    let fitting = kinds_fitting(&rules, &path, query.clone());
                    assert!(
                        fitting.iter().any(|fit| fit == name),
                        "{path} ({query:?}) must fit denied kind {name}, got {fitting:?}"
                    );
                    assert!(
                        fitting.iter().any(|fit| fit == "github.repo.read_other"),
                        "{path} ({query:?}) also fits the fallback, got {fitting:?}"
                    );
                    assert!(
                        fitting.iter().any(|fit| {
                            rules.kind(fit).is_some_and(|k| k.class == Class::Denied)
                        }),
                        "reader refuses {path} before sending"
                    );
                    checked_paths += 1;
                }
            }
        }
    }
    // 57 concrete paths (tails expanded to 1, 2 and 4 segments) with and without a query.
    assert_eq!(checked_paths, 114);
}

#[test]
fn github_revision_eleven_keeps_unlisted_and_collaborator_permission_reads_on_fallback() {
    let rules = github_rule_set_for_named_release("cortexkit-defaults-2026.12.8").unwrap();
    let undeclared_query = || Constraints {
        required: Some(vec!["unexpected_param".to_owned()]),
        ..Constraints::default()
    };
    for path in [
        "/repos/o/r/actions/artifacts/1/zip",
        "/repos/o/r/tarball/main",
        "/repos/o/r/zipball/main",
        "/repos/o/r/branches/main",
        "/repos/o/r/branches",
        "/repos/o/r/rulesets",
        "/repos/o/r/rulesets/1",
        "/repos/o/r/installation",
        "/repos/o/r/environments-x",
        "/repos/o/r/collaborators/octocat/permission",
        "/repos/o/r/collaborators-x",
        "/repos/o/r/secret-scanning",
        "/repos/o/r/traffic",
    ] {
        for query in [None, Some(undeclared_query())] {
            assert_eq!(
                kinds_fitting(&rules, path, query.clone()),
                ["github.repo.read_other".to_owned()],
                "{path} ({query:?}) goes to the fallback alone"
            );
        }
    }
    // The two neighboring boundaries of `collaborators` and `collaborators/{name}`.
    for path in [
        "/repos/o/r/collaborators",
        "/repos/o/r/collaborators/octocat",
        "/repos/o/r/hooks",
        "/repos/o/r/hooks/1",
        "/repos/o/r/environments",
        "/repos/o/r/environments/production",
    ] {
        let fitting = kinds_fitting(&rules, path, Some(undeclared_query()));
        assert!(
            fitting.iter().any(|fit| rules
                .kind(fit)
                .is_some_and(|kind| kind.class == Class::Denied)),
            "{path} is refused, got {fitting:?}"
        );
    }
}

/// The names of the kinds in `rules` that fit one concrete GET, checked one kind at a
/// time with the signer's own overlap rule.
fn kinds_fitting(rules: &RuleSet, path: &str, query: Option<Constraints>) -> Vec<String> {
    let probe = probe_concrete_request(path, query);
    let fits = |kind: &&Kind| {
        let mut kind = (*kind).clone();
        kind.fallback = false;
        kind.ownership = None;
        let mut pair = rules.clone();
        pair.actions.clear();
        pair.kinds = vec![kind, probe.clone()];
        match RuleSet::parse_canonical(&canonical_bytes(&pair).unwrap()) {
            Err(PolicyError::RequestOverlap) => true,
            // A GraphQL kind that needs `node_repository` cannot fit a REST probe.
            Ok(_) | Err(PolicyError::MissingNodeRepository) => false,
            Err(error) => panic!("{error}"),
        }
    };
    rules
        .kinds
        .iter()
        .filter(fits)
        .map(|kind| kind.kind.clone())
        .collect()
}

#[test]
fn github_fallback_is_the_only_fit_for_unnamed_reads_and_second_to_specific_ones() {
    const FALLBACK: &str = "github.repo.read_other";
    let rules = github_rule_set_for_named_release("cortexkit-defaults-2026.12.7").unwrap();
    for path in [
        "pulls",
        "contents/a/b.rs",
        "compare/a...b",
        "git/ref/heads/x",
        "check-suites/1",
    ] {
        assert_eq!(
            kinds_fitting(&rules, &format!("/repos/o/r/{path}"), None),
            [FALLBACK],
            "{path}"
        );
    }
    for (path, specific) in [
        ("pulls/1", "github.pull_request.get"),
        ("commits/x/status", "github.commit.status"),
        (
            "contents/.github/workflows/ci.yml",
            "github.workflow_file.get",
        ),
    ] {
        let fitting = kinds_fitting(&rules, &format!("/repos/o/r/{path}"), None);
        let ordinary: Vec<_> = fitting.iter().filter(|kind| *kind != FALLBACK).collect();
        assert_eq!(ordinary, [specific], "{path}");
        assert_eq!(fitting.len(), 2, "{path} also fits the fallback");
    }
    // A query that the specific kind does not declare leaves only the fallback.
    let undeclared = Constraints {
        required: Some(vec!["x".into()]),
        ..Constraints::default()
    };
    assert_eq!(
        kinds_fitting(&rules, "/repos/o/r/pulls/1", Some(undeclared)),
        [FALLBACK]
    );
    for outside in ["/repos/o/r", "/search/code", "/user"] {
        assert!(
            !kinds_fitting(&rules, outside, None).contains(&FALLBACK.to_owned()),
            "{outside}"
        );
    }
}

#[test]
fn github_revision_ten_still_rejects_overlap_between_ordinary_kinds() {
    let mut rules = github_rule_set_for_named_release("cortexkit-defaults-2026.12.7").unwrap();
    rules
        .kinds
        .push(probe_concrete_request("/repos/o/r/pulls/1", None));
    assert_eq!(
        RuleSet::parse_canonical(&canonical_bytes(&rules).unwrap()),
        Err(PolicyError::RequestOverlap)
    );
}

#[test]
fn github_revision_eight_rejects_a_template_overlapping_commit_get() {
    let mut rules = github_rule_set_for_named_release("cortexkit-defaults-2026.12.5").unwrap();
    let mut overlapping = rules
        .kinds
        .iter()
        .find(|kind| kind.kind == "github.commit.get")
        .unwrap()
        .clone();
    overlapping.kind = "github.commit.subresource".into();
    let [Request::Rest(rest)] = overlapping.requests.as_mut_slice() else {
        panic!("expected one REST request for github.commit.get");
    };
    rest.path = "/repos/{owner}/{repo}/commits/{sha}".into();
    rules.kinds.push(overlapping);
    assert_eq!(
        RuleSet::parse_canonical(&canonical_bytes(&rules).unwrap()),
        Err(PolicyError::RequestOverlap)
    );
}

/// A probe kind holding one literal REST request, shaped like a single concrete
/// outgoing call. Adding it to the default rules fails with `RequestOverlap`
/// exactly when the call matches an existing kind's template.
fn probe_concrete_request(path: &str, query: Option<Constraints>) -> Kind {
    Kind {
        kind: "probe_concrete_request".into(),
        class: Class::Read,
        approval: Approval::None,
        identity: Identity::Agent,
        credential: Some(Credential {
            github_permissions: [("contents".to_owned(), "read".to_owned())].into(),
        }),
        ownership: None,
        requests: vec![Request::Rest(Box::new(RestRequest {
            method: "GET".into(),
            host: "api.github.com".into(),
            path: path.into(),
            body: None,
            query,
        }))],
        consent: None,
        fallback: false,
    }
}

/// The concrete call matches `kind`'s template and no other kind's: the probe
/// overlaps the full default rules, and parses cleanly once `kind` is removed.
fn concrete_request_matches_only(path: &str, query: Option<Constraints>, kind: &str) {
    let rules = github_default_rule_set().unwrap();
    let mut routed = rules.clone();
    routed
        .kinds
        .push(probe_concrete_request(path, query.clone()));
    assert_eq!(
        RuleSet::parse_canonical(&canonical_bytes(&routed).unwrap()),
        Err(PolicyError::RequestOverlap),
        "{path}"
    );
    let mut unrouted = rules.clone();
    unrouted.kinds.retain(|candidate| candidate.kind != kind);
    unrouted.kinds.push(probe_concrete_request(path, query));
    RuleSet::parse_canonical(&canonical_bytes(&unrouted).unwrap())
        .expect("probe should match only the removed kind");
}

/// The concrete call matches no kind's template: the probe parses cleanly
/// against the full default rules.
fn concrete_request_matches_nothing(path: &str) {
    let mut rules = github_default_rule_set().unwrap();
    rules.kinds.push(probe_concrete_request(path, None));
    RuleSet::parse_canonical(&canonical_bytes(&rules).unwrap())
        .expect("probe should match no kind");
}

#[test]
fn github_default_review_comment_list_routes_pr_comment_reads() {
    concrete_request_matches_only(
        "/repos/o/r/pulls/42/comments",
        None,
        "github.pull_request.review_comments",
    );
    let all_five = Constraints {
        optional: Some(vec![
            "direction".into(),
            "page".into(),
            "per_page".into(),
            "since".into(),
            "sort".into(),
        ]),
        ..Constraints::default()
    };
    concrete_request_matches_only(
        "/repos/o/r/pulls/42/comments",
        Some(all_five),
        "github.pull_request.review_comments",
    );
    // Sibling comment and file reads keep their own kinds.
    concrete_request_matches_only(
        "/repos/o/r/issues/42/comments",
        None,
        "github.issue_comments.list",
    );
    concrete_request_matches_only(
        "/repos/o/r/pulls/42/files",
        None,
        "github.pull_request.files",
    );
}

#[test]
fn github_default_review_comment_list_rejects_an_undocumented_state_parameter() {
    // `state` is not one of the five documented parameters, so a review
    // comment list call carrying it matches no kind's template.
    let state = Constraints {
        fixed: Some(std::collections::BTreeMap::from([(
            "state".to_owned(),
            serde_json::json!("open"),
        )])),
        ..Constraints::default()
    };
    let mut rules = github_default_rule_set().unwrap();
    rules.kinds.push(probe_concrete_request(
        "/repos/o/r/pulls/42/comments",
        Some(state),
    ));
    RuleSet::parse_canonical(&canonical_bytes(&rules).unwrap())
        .expect("probe with an undocumented parameter should match no kind");
}

#[test]
fn github_default_commit_read_routes_branches_and_shas_to_commit_get() {
    concrete_request_matches_only("/repos/o/r/commits/main", None, "github.commit.get");
    concrete_request_matches_only(
        &format!(
            "/repos/o/r/commits/{}",
            "0123456789abcdef0123456789abcdef01234567"
        ),
        None,
        "github.commit.get",
    );
    // Sibling commit templates keep their own reads.
    concrete_request_matches_only(
        &format!(
            "/repos/o/r/commits/{}/check-runs",
            "0123456789abcdef0123456789abcdef01234567"
        ),
        None,
        "github.commit.check_runs",
    );
    concrete_request_matches_only(
        &format!(
            "/repos/o/r/commits/{}/status",
            "0123456789abcdef0123456789abcdef01234567"
        ),
        None,
        "github.commit.status",
    );
}

#[test]
fn github_default_workflow_file_read_routes_top_level_files_only() {
    concrete_request_matches_only(
        "/repos/o/r/contents/.github/workflows/ci.yml",
        None,
        "github.workflow_file.get",
    );
    let pinned_ref = Constraints {
        fixed: Some(std::collections::BTreeMap::from([(
            "ref".to_owned(),
            serde_json::json!("main"),
        )])),
        ..Constraints::default()
    };
    concrete_request_matches_only(
        "/repos/o/r/contents/.github/workflows/ci.yml",
        Some(pinned_ref),
        "github.workflow_file.get",
    );
    // Other repository files, nested workflow paths, and the directory itself
    // match nothing.
    concrete_request_matches_nothing("/repos/o/r/contents/README.md");
    concrete_request_matches_nothing("/repos/o/r/contents/.github/CODEOWNERS");
    concrete_request_matches_nothing("/repos/o/r/contents/.github/workflows/nested/ci.yml");
    concrete_request_matches_nothing("/repos/o/r/contents/.github/workflows");
    // The Actions workflow read keeps its own path.
    concrete_request_matches_only(
        "/repos/o/r/actions/workflows/ci.yml",
        None,
        "github.actions.workflow.get",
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
