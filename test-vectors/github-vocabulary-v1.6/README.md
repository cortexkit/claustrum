# GitHub vocabulary v1.6

`github.group.delete_comments` lets a bot delete harmful comments from strangers.
It is a separate permission. Its effect is `change`, but it is **not** part of the
Change group. Every v1.5 kind, action and group keeps its definition and digest.

## Requests

All paths start at `https://api.github.com/repos/{owner}/{repo}/`. Both actions
take a positive numeric comment ID, no query parameters and no body. Neither
action can delete an issue, a pull request or a review.

| Action | First read | Write | Path for both requests | Write permission |
| --- | --- | --- | --- | --- |
| `comment_delete` | `github.issue_comment.get` | `delete_issue_comment` | `issues/comments/{id}` | `issues: write` |
| `review_comment_delete` | `github.review_comment.get` | `delete_review_comment` | `pulls/comments/{id}` | `pull_requests: write` |

For `strangers_comment`, read the comment first. Then use **that author's login**
for `github.collaborator_permission.get`, a `GET` of
`collaborators/{name}/permission` in the same repository (`metadata: read`). This
does not permit listing collaborators. The existing discussion read uses
`issues: read` and `pull_requests: read`. The review read uses `pull_requests: read`.
Neither new read is a standalone action.

`ownership.reads` gives the order. The action definition is a sorted set, not an
execution plan. The vault checks that a requested kind belongs to the granted
action. Service Connections checks both replies before sending the deletion:

- The author must be a `User` with `author_association` of `NONE`, `FIRST_TIMER`
  or `FIRST_TIME_CONTRIBUTOR`.
- The repository's `permission` and `role_name` must agree, both `read` or both
  `none`. A missing or unfamiliar value is not proof that the author is a stranger.

## Verification

Pin `github-vocabulary.json` by its `SHA256SUMS` entry. The file is canonical
JSON without a trailing newline. It describes [revision 13](../../crates/credentials-core/policy-defaults/github-2026.12.10.json).
The [action](../github-vocabulary-v1/README.md#definitions-and-digests) and
[group](../github-vocabulary-v1.2/README.md#group-digests) digest formats are unchanged.
To compare the file and checksum with the vault's generator, run:

```sh
cargo test --locked -p credentials-core --features test-support --lib regenerates_github_vocabulary_with_comment_deletion_v1_6
```
