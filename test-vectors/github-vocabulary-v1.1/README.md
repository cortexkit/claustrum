# GitHub vocabulary v1.1

Vendor `github-vocabulary.json` and pin its SHA-256 from `SHA256SUMS`. The file
is RFC 8785 canonical JSON, with no trailing newline. Its `kind` is
`github-vocabulary/v1.1`.

Compared with [v1](../github-vocabulary-v1/README.md), v1.1 adds 16 pre-read
memberships: reads the gateway performs to carry out an action. Each affected
action's definition is the sorted union of its existing kinds and its pre-reads.
Its definition digest is recomputed by the [v1 rule](../github-vocabulary-v1/README.md#definitions-and-digests).
Action labels and effects, the signed rules release, and request matching are
unchanged.

The vault still supports v1. A v1 digest matches only the kinds in the v1
definition; it does not gain any pre-reads. Use the v1.1 digest when requesting a
token for a kind added to an action in v1.1. Signed-policy authorization still
applies.

## Query parameters

In matcher `github-rest-graphql/v1`, a REST alternative without a `query`
member allows any query parameters when the kind's `class` is `read`, and none
for any other class. A present `query` allows only the parameters it names
(`required`, `optional`, `fixed`), plus others only when `additional` is
`"allow"`; so `query: {}` allows no query parameters for any class. The same
rule holds in v1.

## Regeneration

From the repository root:

```sh
CK_EMIT_GITHUB_VOCABULARY=1 cargo test --locked -p credentials-core --features test-support --lib regenerates_github_vocabulary_with_pre_reads_v1_1
```

Without the environment variable, the test compares both generated files byte
for byte. Publish a new vocabulary version rather than rewriting a published
one.
