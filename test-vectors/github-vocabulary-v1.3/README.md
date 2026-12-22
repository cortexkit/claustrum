# GitHub vocabulary v1.3

Vendor `github-vocabulary.json` and pin its SHA-256 from `SHA256SUMS`. The file
is RFC 8785 canonical JSON, with no trailing newline. Its `kind` is
`github-vocabulary/v1.3`.

v1.3 publishes the rules release
[`cortexkit-defaults-2026.12.7`](../../crates/credentials-core/policy-defaults/github-2026.12.7.json)
(revision 10). Compared with [v1.2](../github-vocabulary-v1.2/README.md), it adds
one kind and one action, both named `github.repo.read_other` ("Read other
information in the repository", effect `read`). The action joins
`github.group.read`, so the digest of that group changes. All other kinds, actions
and definition digests, and the Change and Send groups with their digests, are
unchanged.

## The fallback kind

The record of the new kind has the member `"fallback": true`. Readers that refuse
unknown members must accept it, and keep it when they recompute the action's
`definition_digest`. No other kind has the member, and `true` is its only legal
value. Use the kind like this:

1. Match the request against all other kinds first. If one of them fits, use only
   that kind. The fallback is then not in the set of matching kinds.
2. If none fits, the fallback takes the request if its own method, host and path fit.
   This includes a request whose path fits another kind but whose query does not.
3. Exception: if the method, host and path fit another kind that the policy denies,
   or one whose approval is not `none`, refuse the request, whatever the query is.

The wire contract has the full rules under
[Fallback kind](../../docs/wire-contract-v1.md#fallback-kind).

## The fallback action in grants

The vault treats the action `github.repo.read_other` as granted for a bot and
repository only while every other action with effect `read` in this version is also
in effect there. Several grants can cover them together. If a person removes one
read, the vault refuses a token for `github.repo.read_other` with
`grant_not_in_effect`. The other reads keep working. Without this rule, a removed
read could still be sent through the fallback with an undeclared query parameter.

## Digests

Definition digests follow the
[v1 rule](../github-vocabulary-v1/README.md#definitions-and-digests), and group
digests follow the [v1.2 rule](../github-vocabulary-v1.2/README.md#group-digests).

## Regeneration

From the repository root:

```sh
CK_EMIT_GITHUB_VOCABULARY=1 cargo test --locked -p credentials-core --features test-support --lib regenerates_github_vocabulary_with_fallback_read_v1_3
```

Without the environment variable, the test compares both generated files byte
for byte. Publish a new vocabulary version rather than rewriting a published
one.
