# GitHub vocabulary v1.7

`github.group.label_issues` lets a bot add existing labels to, or remove them
from, an issue someone else opened in a bound repository. Its only action is
`issue_label` (`change`). It is not part of the Change group. All v1.6 kinds,
actions and groups keep their definitions and digests, including `issue_edit`
and the two REST label writes that require the bot's own issue.

## Checked requests

Service Connections performs `issue_in_repository` for **both** writes:

1. `github.issue.get`: read the numbered issue in the bound repository. Reject
   pull requests and require the returned issue to match the repository and number.
2. `github.label.list`: `GET /repos/{owner}/{repo}/labels` with `per_page=100`
   and `page` from 1 through 10, no other parameters (`issues: read`). Find every
   requested name before writing. If a name is missing or cannot be verified,
   stop. A slash in a label such as `area/api` is data, never a path segment.

Use the issue's `node_id` as `input.labelableId` and only the matched labels'
node IDs as `input.labelIds` in these fixed GraphQL mutations (`issues: write`):

| Kind | Mutation |
| --- | --- |
| `add_labels_to_issue` | `addLabelsToLabelable` |
| `remove_labels_from_issue` | `removeLabelsFromLabelable` |

These are named calls, not permission to send arbitrary GraphQL. Do not accept
caller-supplied node IDs, replace the whole label list, or combine this with an
edit to the issue. The vault checks the action, digest, kind and repository.
Service Connections checks the replies and supplies the IDs. This action cannot
create labels or use `node_repository` to look up which repository owns an
arbitrary node ID.

## Verification

Compare `github-vocabulary.json` against `SHA256SUMS`. The canonical JSON has no
trailing newline. It describes [revision 14](../../crates/credentials-core/policy-defaults/github-2026.12.11.json).
The [action](../github-vocabulary-v1/README.md#definitions-and-digests) and
[group](../github-vocabulary-v1.2/README.md#group-digests) digest formats are unchanged.

```sh
cargo test --locked -p credentials-core --features test-support --lib regenerates_github_vocabulary_with_issue_labels_v1_7
```
