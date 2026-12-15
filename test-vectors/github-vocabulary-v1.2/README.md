# GitHub vocabulary v1.2

Vendor `github-vocabulary.json` and pin its SHA-256 from `SHA256SUMS`. The file
is RFC 8785 canonical JSON, with no trailing newline. Its `kind` is
`github-vocabulary/v1.2`.

v1.2 adds three action groups: `github.group.read` (Read), `github.group.change`
(Change), and `github.group.send` (Send). Each group contains every action with
its effect, and each action belongs to exactly one group. Groups and their
member action IDs are sorted by ID. Actions, including their definition digests,
and the kinds, hosts, and matcher rules are unchanged from [v1.1](../github-vocabulary-v1.1/README.md).

## Group digests

Resolve each member ID to its `definition_digest` in `actions`, keeping the
member IDs in ascending order. For example, the input for the Change group
has this shape (other members omitted):

```json
{
  "group": "github.group.change",
  "kind": "github-action-group/v1",
  "members": [
    {
      "definition_digest": "3ae922a12e0bf1f000085e7014b93d9ba7ceb0e232ca113b02af4da9b875ddf9",
      "id": "pr_draft"
    }
  ]
}
```

The group digest is the lowercase hexadecimal SHA-256 of that object's RFC 8785
encoding with no trailing newline. It does not hash the group label or effect;
readers take those from their own pinned copy of the vocabulary.

## Regeneration

From the repository root:

```sh
CK_EMIT_GITHUB_VOCABULARY=1 cargo test --locked -p credentials-core --features test-support --lib regenerates_github_vocabulary_with_groups_v1_2
```

Without the environment variable, the test compares both generated files byte
for byte. Publish a new vocabulary version rather than rewriting a published
one.
