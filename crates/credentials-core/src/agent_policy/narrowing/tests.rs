use super::*;
use crate::agent_policy::{
    github_default_rule_set, github_rule_set_for_named_release, Class, Consent, Identity,
    AGENT_POLICY_SCHEMA_V1,
};

fn with_shipped_default(edit: impl FnOnce(&mut RuleSet)) -> Result<(), PolicyError> {
    let mut rules = github_default_rule_set().unwrap();
    edit(&mut rules);
    validate_policy_with_rules(rules)
}

fn revision_one_rules() -> RuleSet {
    github_rule_set_for_release(
        "cortexkit-defaults-2026.11",
        "aca7b285dce9d1ebff602aae291d0205779a932fc47cf2afd380b3ee5d91f1a7",
    )
    .unwrap()
}

fn validate_policy_with_rules(rules: RuleSet) -> Result<(), PolicyError> {
    let policy = AgentPolicy {
        schema: AGENT_POLICY_SCHEMA_V1.into(),
        version: 1,
        issued_at_unix_secs: 1,
        root_key_id: "0123456789abcdef".into(),
        rule_sets: [("github".into(), rules)].into(),
        bindings: vec![],
    };
    let policy = AgentPolicy::parse_canonical(&policy.canonical_bytes().unwrap()).unwrap();
    validate_signer_rule_sets(&policy)
}

fn kind_mut<'a>(rules: &'a mut RuleSet, name: &str) -> &'a mut Kind {
    rules
        .kinds
        .iter_mut()
        .find(|kind| kind.kind == name)
        .unwrap()
}

fn multi_request_kind(rules: &mut RuleSet) -> &mut Kind {
    rules
        .kinds
        .iter_mut()
        .find(|kind| kind.requests.len() > 1)
        .unwrap()
}

#[test]
fn signer_accepts_the_named_release_unchanged() {
    let previous = revision_one_rules();
    assert_eq!((previous.revision, previous.kinds.len()), (1, 39));
    assert_eq!(validate_policy_with_rules(previous), Ok(()));

    let revision_two = github_rule_set_for_release(
        "cortexkit-defaults-2026.11.2",
        "c67bdaaeec7e2c86d3672afc1e7056b0dffecb3b37e9ab17b36414640d1599db",
    )
    .unwrap();
    assert_eq!((revision_two.revision, revision_two.kinds.len()), (2, 45));
    assert_eq!(validate_policy_with_rules(revision_two), Ok(()));

    let revision_three = github_rule_set_for_release(
        "cortexkit-defaults-2026.11.3",
        "e7676294619e771cce4a16b2abcf22d0309fa11f05473e42c90b8a9304c2ba5f",
    )
    .unwrap();
    assert_eq!(
        (revision_three.revision, revision_three.kinds.len()),
        (3, 45)
    );
    assert_eq!(validate_policy_with_rules(revision_three), Ok(()));

    let revision_four = github_rule_set_for_release(
        "cortexkit-defaults-2026.12",
        "291a831d53979fc1f30956618d922753d197f4c7be2367ab8ab53ed1b1eb9162",
    )
    .unwrap();
    assert_eq!((revision_four.revision, revision_four.kinds.len()), (4, 45));
    assert_eq!(validate_policy_with_rules(revision_four), Ok(()));

    let revision_five = github_rule_set_for_release(
        "cortexkit-defaults-2026.12.2",
        "7b24b175b7bbbafcb0617d8900dae12c479463ce753138037b2c28d321547fb8",
    )
    .unwrap();
    assert_eq!((revision_five.revision, revision_five.kinds.len()), (5, 51));
    assert_eq!(validate_policy_with_rules(revision_five), Ok(()));

    let revision_six = github_rule_set_for_release(
        "cortexkit-defaults-2026.12.3",
        "f3dcb21a72dbdbc6b83c2a64d13baf765cb213a7ccb6fce48546690ac11d05eb",
    )
    .unwrap();
    assert_eq!((revision_six.revision, revision_six.kinds.len()), (6, 52));
    assert_eq!(validate_policy_with_rules(revision_six), Ok(()));

    let revision_seven = github_rule_set_for_release(
        "cortexkit-defaults-2026.12.4",
        "c991bf642ae9751ccbfef499d6d4fee7fc9931cb28565308d5228b2151f22c21",
    )
    .unwrap();
    assert_eq!(
        (revision_seven.revision, revision_seven.kinds.len()),
        (7, 56)
    );
    assert_eq!(validate_policy_with_rules(revision_seven), Ok(()));

    let revision_eight = github_rule_set_for_release(
        "cortexkit-defaults-2026.12.5",
        "19bda539ca42c57ff6cd4a342cfa3ccc7ef7fd39f70e6effb7c94fd406d9e803",
    )
    .unwrap();
    assert_eq!(
        (revision_eight.revision, revision_eight.kinds.len()),
        (8, 58)
    );
    assert_eq!(validate_policy_with_rules(revision_eight), Ok(()));

    let current = github_default_rule_set().unwrap();
    assert_eq!((current.revision, current.kinds.len()), (9, 59));
    assert_eq!(validate_policy_with_rules(current), Ok(()));

    let revision_ten = github_rule_set_for_release(
        "cortexkit-defaults-2026.12.7",
        "9bb8e59cbcee26734a9b9250f9596fed5d3371543931b03edede0e513912797b",
    )
    .unwrap();
    assert_eq!((revision_ten.revision, revision_ten.kinds.len()), (10, 60));
    assert_eq!(validate_policy_with_rules(revision_ten), Ok(()));

    let revision_eleven = github_rule_set_for_release(
        "cortexkit-defaults-2026.12.8",
        "8a8681529f846c5ef3a88c03c56d792602d08f2ed6c8620a7b99d750169d5a42",
    )
    .unwrap();
    assert_eq!(
        (revision_eleven.revision, revision_eleven.kinds.len()),
        (11, 66)
    );
    assert_eq!(validate_policy_with_rules(revision_eleven), Ok(()));

    let revision_twelve = github_rule_set_for_release(
        "cortexkit-defaults-2026.12.9",
        "62114b1435fa24708e223bb64a667f42c04462ae7f66eb2435ca0aead90addd3",
    )
    .unwrap();
    assert_eq!(
        (revision_twelve.revision, revision_twelve.kinds.len()),
        (12, 72)
    );
    assert_eq!(validate_policy_with_rules(revision_twelve), Ok(()));
}

#[test]
fn signer_narrows_the_new_bot_reads_to_contents_read_only() {
    for kind in ["github.commit.get", "github.workflow_file.get"] {
        // Tightening the approval on a new read is a narrowing.
        assert_eq!(
            with_shipped_default(|rules| {
                kind_mut(rules, kind).approval = Approval::Once;
            }),
            Ok(()),
            "{kind}"
        );
        // Raising its level, or adding another entry, is not.
        assert_eq!(
            with_shipped_default(|rules| {
                for level in kind_mut(rules, kind)
                    .credential
                    .as_mut()
                    .unwrap()
                    .github_permissions
                    .values_mut()
                {
                    *level = "write".into();
                }
            }),
            Err(PolicyError::RuleSetNotNarrowed),
            "{kind}"
        );
        assert_eq!(
            with_shipped_default(|rules| {
                kind_mut(rules, kind)
                    .credential
                    .as_mut()
                    .unwrap()
                    .github_permissions
                    .insert("pull_requests".into(), "read".into());
            }),
            Err(PolicyError::RuleSetNotNarrowed),
            "{kind}"
        );
    }
}

#[test]
fn signer_refuses_a_revision_two_kind_in_a_revision_one_policy() {
    let mut previous = revision_one_rules();
    let mut current = github_default_rule_set().unwrap();
    previous
        .kinds
        .push(kind_mut(&mut current, "github.issue_timeline.list").clone());
    assert_eq!(
        validate_policy_with_rules(previous),
        Err(PolicyError::RuleSetNotNarrowed)
    );
}

#[test]
fn signer_allows_removing_a_kind() {
    assert_eq!(
        with_shipped_default(|rules| {
            let unreferenced = rules
                .kinds
                .iter()
                .position(|kind| {
                    kind.kind != "node_repository"
                        && !rules
                            .actions
                            .iter()
                            .flat_map(|a| &a.legs)
                            .any(|leg| leg.kind == kind.kind)
                        && !rules
                            .kinds
                            .iter()
                            .filter_map(|k| k.ownership.as_ref())
                            .any(|own| own.reads.contains(&kind.kind))
                })
                .unwrap();
            rules.kinds.remove(unreferenced);
        }),
        Ok(())
    );
}

#[test]
fn signer_allows_removing_an_action() {
    assert_eq!(
        with_shipped_default(|rules| {
            rules.actions.remove(0);
        }),
        Ok(())
    );
}

#[test]
fn signer_allows_changing_approval_from_none_to_once() {
    assert_eq!(
        with_shipped_default(|rules| kind_mut(rules, "add_issue_comment").approval = Approval::Once),
        Ok(())
    );
}

#[test]
fn signer_allows_removing_a_permission_entry() {
    assert_eq!(
        with_shipped_default(|rules| {
            let permissions = &mut kind_mut(rules, "enqueue_pull_request")
                .credential
                .as_mut()
                .unwrap()
                .github_permissions;
            assert_eq!(permissions.remove("merge_queues").as_deref(), Some("write"));
        }),
        Ok(())
    );
}

#[test]
fn signer_allows_lowering_a_permission_level() {
    assert_eq!(
        with_shipped_default(|rules| {
            let level = kind_mut(rules, "add_issue_comment")
                .credential
                .as_mut()
                .unwrap()
                .github_permissions
                .values_mut()
                .find(|level| level.as_str() == "write")
                .unwrap();
            *level = "read".into();
        }),
        Ok(())
    );

    // The shipped revision has no admin permissions, so exercise the complete ladder
    // against a baseline containing admin as well.
    let default = BTreeMap::from([("issues".into(), "admin".into())]);
    for lower in ["write", "read"] {
        assert!(permissions_are_narrower_or_equal(
            &BTreeMap::from([("issues".into(), lower.into())]),
            &default
        ));
    }
}

#[test]
fn signer_allows_removing_a_request_alternative() {
    assert_eq!(
        with_shipped_default(|rules| {
            multi_request_kind(rules).requests.remove(0);
        }),
        Ok(())
    );
}

#[test]
fn signer_refuses_an_unknown_default_release() {
    assert_eq!(
        with_shipped_default(|rules| rules.source.release = "unknown-release".into()),
        Err(PolicyError::UnknownDefaultRelease)
    );
}

#[test]
fn signer_refuses_an_unknown_default_digest() {
    assert_eq!(
        with_shipped_default(|rules| rules.source.sha256 = "0".repeat(64)),
        Err(PolicyError::UnknownDefaultDigest)
    );
}

#[test]
fn signer_refuses_rule_set_metadata_changes() {
    fn revision(rules: &mut RuleSet) {
        rules.revision += 1;
    }
    fn remove_host(rules: &mut RuleSet) {
        rules.hosts.retain(|host| !host.starts_with("uploads."));
    }
    fn change_redirects(rules: &mut RuleSet) {
        rules
            .redirect_hosts
            .push(format!("redirect.{}", rules.hosts[0]));
    }
    for (case, edit) in [
        ("revision", revision as fn(&mut RuleSet)),
        ("host", remove_host),
        ("redirect hosts", change_redirects),
    ] {
        assert_eq!(
            with_shipped_default(edit),
            Err(PolicyError::RuleSetNotNarrowed),
            "{case}"
        );
    }

    let default = github_default_rule_set().unwrap();
    let mut candidate = default.clone();
    candidate.rule_set.push_str("-other");
    assert_eq!(
        validate_narrowing(&candidate, &default),
        Err(PolicyError::RuleSetNotNarrowed)
    );
    let mut candidate = default.clone();
    candidate.extractor.push_str("-other");
    assert_eq!(
        validate_narrowing(&candidate, &default),
        Err(PolicyError::RuleSetNotNarrowed)
    );
}

#[test]
fn signer_refuses_changes_to_kinds_or_request_alternatives() {
    fn new_kind(rules: &mut RuleSet) {
        let mut denied = rules.kinds[0].clone();
        denied.kind = "unknown".into();
        denied.class = Class::Denied;
        denied.requests.clear();
        denied.credential = None;
        denied.ownership = None;
        denied.consent = None;
        rules.kinds.push(denied);
    }
    fn class(rules: &mut RuleSet) {
        let kind = kind_mut(rules, "add_issue_comment");
        kind.class = Class::Operator;
        kind.approval = Approval::Once;
    }
    fn identity(rules: &mut RuleSet) {
        let kind = kind_mut(rules, "github.repo.get");
        kind.identity = Identity::Anonymous;
        kind.credential = None;
    }
    fn remove_credential(rules: &mut RuleSet) {
        kind_mut(rules, "add_issue_comment").credential = None;
    }
    fn ownership(rules: &mut RuleSet) {
        kind_mut(rules, "update_issue_comment").ownership = None;
    }
    fn consent(rules: &mut RuleSet) {
        let kind = kind_mut(rules, "add_issue_comment");
        kind.approval = Approval::Once;
        kind.consent = Some(Consent {
            fields: vec!["body".into()],
        });
    }
    fn request(rules: &mut RuleSet) {
        let request = &mut kind_mut(rules, "add_issue_comment").requests[0];
        let super::super::Request::Rest(rest) = request else {
            panic!("expected REST");
        };
        rest.path.push_str("/extended");
    }
    fn reorder_requests(rules: &mut RuleSet) {
        multi_request_kind(rules).requests.swap(0, 1);
    }
    fn reorder_kinds(rules: &mut RuleSet) {
        rules.kinds.swap(0, 1);
    }
    for (case, edit) in [
        ("new kind", new_kind as fn(&mut RuleSet)),
        ("class", class),
        ("identity", identity),
        ("credential", remove_credential),
        ("ownership", ownership),
        ("consent", consent),
        ("request", request),
        ("request order", reorder_requests),
        ("kind order", reorder_kinds),
    ] {
        assert_eq!(
            with_shipped_default(edit),
            Err(PolicyError::RuleSetNotNarrowed),
            "{case}"
        );
    }
}

#[test]
fn signer_refuses_lowering_approval_from_once_to_none() {
    let candidate = github_default_rule_set().unwrap();
    let mut default = candidate.clone();
    kind_mut(&mut default, "add_issue_comment").approval = Approval::Once;
    assert_eq!(
        validate_narrowing(&candidate, &default),
        Err(PolicyError::RuleSetNotNarrowed)
    );
}

#[test]
fn signer_refuses_adding_or_raising_permissions() {
    assert_eq!(
        with_shipped_default(|rules| {
            kind_mut(rules, "add_issue_comment")
                .credential
                .as_mut()
                .unwrap()
                .github_permissions
                .insert("new_permission".into(), "read".into());
        }),
        Err(PolicyError::RuleSetNotNarrowed)
    );

    assert_eq!(
        with_shipped_default(|rules| {
            let permissions = &mut kind_mut(rules, "add_issue_comment")
                .credential
                .as_mut()
                .unwrap()
                .github_permissions;
            let level = permissions
                .values_mut()
                .find(|level| level.as_str() == "write")
                .unwrap();
            *level = "admin".into();
        }),
        Err(PolicyError::RuleSetNotNarrowed)
    );
}

#[test]
fn signer_refuses_adding_or_editing_actions() {
    assert_eq!(
        with_shipped_default(|rules| {
            let mut action = rules.actions[0].clone();
            action.action = "unknown".into();
            rules.actions.push(action);
        }),
        Err(PolicyError::RuleSetNotNarrowed)
    );

    assert_eq!(
        with_shipped_default(|rules| rules.actions[0].legs[0].optional = Some(true)),
        Err(PolicyError::RuleSetNotNarrowed)
    );
    assert_eq!(
        with_shipped_default(|rules| rules.actions.swap(0, 1)),
        Err(PolicyError::RuleSetNotNarrowed)
    );
}

fn with_fallback_release(edit: impl FnOnce(&mut RuleSet)) -> Result<(), PolicyError> {
    let mut rules = github_rule_set_for_named_release("cortexkit-defaults-2026.12.7").unwrap();
    edit(&mut rules);
    validate_policy_with_rules(rules)
}

fn with_denied_release(edit: impl FnOnce(&mut RuleSet)) -> Result<(), PolicyError> {
    let mut rules = github_rule_set_for_named_release("cortexkit-defaults-2026.12.8").unwrap();
    edit(&mut rules);
    validate_policy_with_rules(rules)
}

const DENIED_RELEASE_KINDS: [&str; 6] = [
    "github.denied.access",
    "github.denied.hooks",
    "github.denied.runners",
    "github.denied.secrets",
    "github.denied.security_findings",
    "github.denied.traffic",
];

#[test]
fn signer_accepts_and_refuses_revision_eleven_by_the_same_rules() {
    assert_eq!(with_denied_release(|_| {}), Ok(()));
    assert_eq!(
        with_denied_release(|rules| rules.source.sha256 = "0".repeat(64)),
        Err(PolicyError::UnknownDefaultDigest)
    );
    assert_eq!(
        with_denied_release(|rules| rules.revision = 12),
        Err(PolicyError::RuleSetNotNarrowed)
    );

    // A denied kind cannot be dropped, trimmed or edited while the fallback that
    // also fits its paths stays in the policy.
    for denied in DENIED_RELEASE_KINDS {
        assert_eq!(
            with_denied_release(|rules| remove_kind(rules, denied)),
            Err(PolicyError::NarrowedUnderFallback),
            "{denied}"
        );
        assert_eq!(
            with_denied_release(|rules| {
                remove_kind(rules, denied);
                remove_kind(rules, FALLBACK);
            }),
            Ok(()),
            "{denied} removed together with the fallback"
        );
    }
    assert_eq!(
        with_denied_release(|rules| {
            kind_mut(rules, "github.denied.secrets").requests.pop();
        }),
        Err(PolicyError::NarrowedUnderFallback)
    );

    // Without the fallback, the ordinary narrowing rules still apply: removal is
    // allowed, but widening a denied kind into a read or changing its paths is not.
    assert_eq!(
        with_denied_release(|rules| {
            remove_kind(rules, FALLBACK);
            kind_mut(rules, "github.denied.hooks").class = Class::Read;
        }),
        Err(PolicyError::RuleSetNotNarrowed)
    );
    assert_eq!(
        with_denied_release(|rules| {
            remove_kind(rules, FALLBACK);
            kind_mut(rules, "github.denied.hooks").requests.pop();
        }),
        Ok(())
    );
    assert_eq!(
        with_denied_release(|rules| {
            let mut extra = kind_mut(rules, "github.denied.hooks").clone();
            extra.kind = "github.denied.extra".into();
            extra.requests.truncate(1);
            let super::super::Request::Rest(rest) = &mut extra.requests[0] else {
                panic!("expected REST request");
            };
            rest.path = "/repos/{owner}/{repo}/unlisted-denied-path".into();
            rules.kinds.push(extra);
        }),
        Err(PolicyError::RuleSetNotNarrowed)
    );

    // Release 2026.12.7 cannot carry a kind added in 2026.12.8.
    assert_eq!(
        with_fallback_release(|rules| {
            let mut denied = rules.kinds[0].clone();
            denied.kind = "github.denied.hooks".into();
            denied.class = Class::Denied;
            denied.credential = None;
            denied.ownership = None;
            denied.consent = None;
            denied.requests.clear();
            rules.kinds.push(denied);
        }),
        Err(PolicyError::RuleSetNotNarrowed)
    );
}

fn remove_kind(rules: &mut RuleSet, name: &str) {
    let before = rules.kinds.len();
    rules.kinds.retain(|kind| kind.kind != name);
    assert_eq!(rules.kinds.len() + 1, before, "{name}");
}

const FALLBACK: &str = "github.repo.read_other";

#[test]
fn signer_accepts_the_fallback_release_and_removing_its_fallback() {
    assert_eq!(with_fallback_release(|_| {}), Ok(()));
    assert_eq!(
        with_fallback_release(|rules| remove_kind(rules, FALLBACK)),
        Ok(())
    );
    // Taking permissions away from the fallback itself leaves every other read alone.
    assert_eq!(
        with_fallback_release(|rules| {
            let credential = kind_mut(rules, FALLBACK).credential.as_mut().unwrap();
            credential.github_permissions.remove("actions").unwrap();
        }),
        Ok(())
    );
}

#[test]
fn signer_refuses_adding_or_removing_the_fallback_mark() {
    // This read has the shape a fallback needs, so only narrowing can refuse the mark.
    let mark = |rules: &mut RuleSet| kind_mut(rules, "github.git.matching_refs").fallback = true;
    assert_eq!(
        with_shipped_default(mark),
        Err(PolicyError::RuleSetNotNarrowed)
    );
    assert_eq!(
        with_fallback_release(|rules| {
            remove_kind(rules, FALLBACK);
            mark(rules);
        }),
        Err(PolicyError::RuleSetNotNarrowed)
    );

    let release = github_rule_set_for_named_release("cortexkit-defaults-2026.12.7").unwrap();
    let mut unmarked = release.clone();
    kind_mut(&mut unmarked, FALLBACK).fallback = false;
    assert_eq!(
        validate_narrowing(&unmarked, &release),
        Err(PolicyError::RuleSetNotNarrowed)
    );
}

#[test]
fn signer_refuses_narrowing_a_read_that_the_kept_fallback_also_fits() {
    fn remove(rules: &mut RuleSet) {
        remove_kind(rules, "github.pull_request.commits");
    }
    fn require_approval(rules: &mut RuleSet) {
        kind_mut(rules, "github.pull_request.commits").approval = Approval::Once;
    }
    fn drop_permission(rules: &mut RuleSet) {
        let kind = kind_mut(rules, "github.pull_request.commits");
        let permissions = &mut kind.credential.as_mut().unwrap().github_permissions;
        permissions.remove("contents").unwrap();
    }
    for (case, edit) in [
        ("remove", remove as fn(&mut RuleSet)),
        ("require approval", require_approval),
        ("drop permission", drop_permission),
    ] {
        assert_eq!(
            with_fallback_release(edit),
            Err(PolicyError::NarrowedUnderFallback),
            "{case}"
        );
        assert_eq!(
            with_fallback_release(|rules| {
                edit(rules);
                remove_kind(rules, FALLBACK);
            }),
            Ok(()),
            "{case} without the fallback"
        );
    }
}

#[test]
fn signer_still_narrows_kinds_outside_the_fallback() {
    assert_eq!(
        with_fallback_release(|rules| {
            kind_mut(rules, "add_issue_comment").approval = Approval::Once;
            kind_mut(rules, "github.search.code").approval = Approval::Once;
            remove_kind(rules, "github.repo.get");
        }),
        Ok(())
    );
}
