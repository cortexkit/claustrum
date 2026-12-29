use std::collections::BTreeMap;

use serde_json::{json, Value};

use super::{canonical_bytes, parse_canonical, PolicyError, RuleSet};

// Transcribed from the action catalog of Plexus (CortexKit's GitHub module, the
// public github.com/cortexkit/plexus repository) at commit 187baca911cc: an export
// of its catalog entries with SHA-256
// 1275025ad276e57f5ab702dc99f6c3f36350c4478302690caee396271744d8e1.
// update_issue_comment checks the target's author; Plexus selects the last own
// comment for edit-last. Search has no repository in its URL: Plexus supplies
// the bound repository to the token partner, and the HTTP broker can't route it.
// github.repo.get still covers only the exact repository root. Revision 2 adds
// six specific reads below it: issue timelines, commit check runs and status,
// matching Git refs, Actions runs and their jobs. Release 2026.11.3 also grants
// pull_requests to reactions and issue reads, which can target pull requests.
// Release 2026.12 grants contents: read for PR creation, base edits, and stack
// writes because GitHub checks whether the app token can read private repo refs.
// Release 2026.12.2 adds six Actions reads so bots can monitor CI without a broad token.
// Release 2026.12.3 adds a PR file-list read. File patches include repository
// contents, so the rule grants contents: read as well as pull_requests: read.
// Release 2026.12.4 adds the last reads that required a broad token and makes
// issue comment paging optional because `gh --paginate` omits `page` on the first request.
// Release 2026.12.5 adds a single-commit read and a workflow-file read under
// .github/workflows, the last bot reads that still needed a broad token.
// Release 2026.12.6 adds a pull request review-comment list read. Listing a
// PR's review comments was the one bot read a day that still needed a broad token.
// Release 2026.12.7 adds one fallback kind for every other read inside the bot's own
// repository. It is selectable but not the default: the services that read signed
// policies refuse unknown members, so a policy carrying `fallback` would stop them.
// Make it the default once those readers support the member.
// Release 2026.12.8 adds six denied kinds that name secret, scanning, access,
// hook, runner and traffic reads so a reader refuses them before the fallback.
// It is selectable but not the default.
// Release 2026.12.9 adds six writes to stop, repeat or start workflow runs.
// It is also selectable, not the default.
// Release 2026.12.10 adds deletion of discussion and review comments after
// checking the comment and its author's permission in the same repository.
// Release 2026.12.11 adds label changes by issue and label IDs. The older
// name-based edits still require an issue the bot opened.
const GITHUB_DEFAULT_RELEASE: &str = "cortexkit-defaults-2026.12.6";
const GITHUB_DEFAULT_SHA256: &str =
    "6b1ba314fcf5b03beba7d5f3bda7f9b90b200b0e1970138335b844658e6df515";

struct Release {
    release: &'static str,
    sha256: &'static str,
    bytes: &'static [u8],
}

// Append entries on release. Signed policies can keep referring to any earlier
// entry, so each entry embeds its own immutable copy of the release artifact.
const GITHUB_RELEASES: &[Release] = &[
    Release {
        release: "cortexkit-defaults-2026.11",
        sha256: "aca7b285dce9d1ebff602aae291d0205779a932fc47cf2afd380b3ee5d91f1a7",
        bytes: include_bytes!("../../policy-defaults/github-2026.11.json"),
    },
    Release {
        release: "cortexkit-defaults-2026.11.2",
        sha256: "c67bdaaeec7e2c86d3672afc1e7056b0dffecb3b37e9ab17b36414640d1599db",
        bytes: include_bytes!("../../policy-defaults/github-2026.11.2.json"),
    },
    Release {
        release: "cortexkit-defaults-2026.11.3",
        sha256: "e7676294619e771cce4a16b2abcf22d0309fa11f05473e42c90b8a9304c2ba5f",
        bytes: include_bytes!("../../policy-defaults/github-2026.11.3.json"),
    },
    Release {
        release: "cortexkit-defaults-2026.12",
        sha256: "291a831d53979fc1f30956618d922753d197f4c7be2367ab8ab53ed1b1eb9162",
        bytes: include_bytes!("../../policy-defaults/github-2026.12.json"),
    },
    Release {
        release: "cortexkit-defaults-2026.12.2",
        sha256: "7b24b175b7bbbafcb0617d8900dae12c479463ce753138037b2c28d321547fb8",
        bytes: include_bytes!("../../policy-defaults/github-2026.12.2.json"),
    },
    Release {
        release: "cortexkit-defaults-2026.12.3",
        sha256: "f3dcb21a72dbdbc6b83c2a64d13baf765cb213a7ccb6fce48546690ac11d05eb",
        bytes: include_bytes!("../../policy-defaults/github-2026.12.3.json"),
    },
    Release {
        release: "cortexkit-defaults-2026.12.4",
        sha256: "c991bf642ae9751ccbfef499d6d4fee7fc9931cb28565308d5228b2151f22c21",
        bytes: include_bytes!("../../policy-defaults/github-2026.12.4.json"),
    },
    Release {
        release: "cortexkit-defaults-2026.12.5",
        sha256: "19bda539ca42c57ff6cd4a342cfa3ccc7ef7fd39f70e6effb7c94fd406d9e803",
        bytes: include_bytes!("../../policy-defaults/github-2026.12.5.json"),
    },
    Release {
        release: GITHUB_DEFAULT_RELEASE,
        sha256: GITHUB_DEFAULT_SHA256,
        bytes: include_bytes!("../../policy-defaults/github-2026.12.6.json"),
    },
    Release {
        release: "cortexkit-defaults-2026.12.7",
        sha256: "9bb8e59cbcee26734a9b9250f9596fed5d3371543931b03edede0e513912797b",
        bytes: include_bytes!("../../policy-defaults/github-2026.12.7.json"),
    },
    Release {
        release: "cortexkit-defaults-2026.12.8",
        sha256: "8a8681529f846c5ef3a88c03c56d792602d08f2ed6c8620a7b99d750169d5a42",
        bytes: include_bytes!("../../policy-defaults/github-2026.12.8.json"),
    },
    Release {
        release: "cortexkit-defaults-2026.12.9",
        sha256: "62114b1435fa24708e223bb64a667f42c04462ae7f66eb2435ca0aead90addd3",
        bytes: include_bytes!("../../policy-defaults/github-2026.12.9.json"),
    },
    Release {
        release: "cortexkit-defaults-2026.12.10",
        sha256: "50a15d2c8c5dd69195a4ef77b9c0a13cf5504cbbc9d848c41c573f9be15ee018",
        bytes: include_bytes!("../../policy-defaults/github-2026.12.10.json"),
    },
    Release {
        release: "cortexkit-defaults-2026.12.11",
        sha256: "710dacd0b7ba8bc6d085a419fbf9209f0bd15bc8173098b2e6b49992a39eb248",
        bytes: include_bytes!("../../policy-defaults/github-2026.12.11.json"),
    },
];

/// Load the release default for GitHub, with `source` identifying the embedded bytes.
#[cfg(any(test, feature = "test-support"))]
pub fn github_default_rule_set() -> Result<RuleSet, PolicyError> {
    github_rule_set_for_release(GITHUB_DEFAULT_RELEASE, GITHUB_DEFAULT_SHA256)
}

pub(crate) fn github_rule_set_for_named_release(release: &str) -> Result<RuleSet, PolicyError> {
    let artifact = GITHUB_RELEASES
        .iter()
        .find(|item| item.release == release)
        .ok_or(PolicyError::UnknownDefaultRelease)?;
    load_release(artifact)
}

/// An embedded release by name, for tests that need one other than the default.
#[cfg(any(test, feature = "test-support"))]
pub fn github_rule_set_for_test(release: &str) -> RuleSet {
    github_rule_set_for_named_release(release).unwrap()
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn github_rule_set_for_release(
    release: &str,
    sha256: &str,
) -> Result<RuleSet, PolicyError> {
    let mut matching = GITHUB_RELEASES
        .iter()
        .filter(|item| item.release == release)
        .peekable();
    if matching.peek().is_none() {
        return Err(PolicyError::UnknownDefaultRelease);
    }
    let artifact = matching
        .find(|item| item.sha256 == sha256)
        .ok_or(PolicyError::UnknownDefaultDigest)?;
    load_release(artifact)
}

fn load_release(artifact: &Release) -> Result<RuleSet, PolicyError> {
    let mut object: BTreeMap<String, Value> = parse_canonical(artifact.bytes)?;
    // The release artifact omits source so its digest doesn't depend on itself.
    if object
        .insert(
            "source".to_owned(),
            json!({"release": artifact.release, "sha256": artifact.sha256}),
        )
        .is_some()
    {
        return Err(PolicyError::InvalidShape);
    }
    RuleSet::parse_canonical(&canonical_bytes(&object)?)
}

#[cfg(test)]
mod tests;
