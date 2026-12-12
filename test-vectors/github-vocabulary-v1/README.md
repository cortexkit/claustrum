# GitHub vocabulary v1

Vendor `github-vocabulary.json` from the `github-vocabulary-v1` source tag and pin
its SHA-256 from `SHA256SUMS`. The file is RFC 8785 canonical JSON, with no trailing
newline. Its `kind` is `github-vocabulary/v1`. It publishes the vault's
[`cortexkit-defaults-2026.12.6`](../../crates/credentials-core/policy-defaults/github-2026.12.6.json)
rules (revision 9) and the rules' `github-rest-graphql/v1` matcher version. It
does not change signed policy or mint a token.

## Definitions and digests

`kinds` contains each released kind exactly once, sorted by its `kind` ID. Each
record keeps the signed-policy shape, including `requests` and the GitHub App
permission map in `credential.github_permissions` (for example, `issues: write`).
`hosts` and `redirect_hosts` are the release's routing lists; a redirect never
receives a credential.

`actions` sorts by `id`. Each `definition` is the sorted set of kind IDs in that
action, including optional legs. It does not encode the order in which a client
runs the legs. A kind can belong to more than one action. A kind with no named
action has a singleton action with the same ID.

To recompute an action's `definition_digest`, replace each ID in its `definition`
with the complete record from `kinds`, keeping the ID order. Encode the object
`{"definition":[<resolved records>],"matcher_version":"github-rest-graphql/v1"}`
as RFC 8785 JSON, with no trailing newline. The digest is the lowercase hexadecimal
SHA-256 of those bytes. The ID, label and effect of the action are not hashed into
its definition digest; the whole-file checksum also covers those fields.

## Request matching

The [`Rule sets, kinds and actions` and `REST and GraphQL request alternatives`](../../docs/wire-contract-v1.md#rule-sets-kinds-and-actions)
sections of the wire contract define `github-rest-graphql/v1`. In particular:

- A REST alternative matches the exact method and host. Its `path` is an absolute
  template. After the leading `/`, split the request path on `/` and percent-decode
  each segment once as UTF-8. Reject empty segments, `.` and `..`, slash, backslash,
  and ASCII control characters inside segments. A decoded `%` is literal. Match
  decoded literals byte for byte, case-sensitively, with no unmatched segments.

  | Template segment | Accepted decoded value |
  |---|---|
  | `{owner}` | 1–39 ASCII letters, digits or hyphens, beginning and ending with a letter or digit; optionally followed by `_` and 1–16 ASCII letters or digits |
  | `{repo}` | 1–100 ASCII letters, digits, `.`, `_` or `-`, except `.` and `..` |
  | `{number}` | Positive decimal without leading zeroes, up to 2,147,483,647 |
  | `{id}` | Positive decimal without leading zeroes, up to 9,007,199,254,740,991 |
  | `{sha}` | Exactly 40 or 64 lowercase hexadecimal digits |
  | `{name}` | One normalized segment, 1–255 UTF-8 bytes |
  | `{param*}` | One or more `name` segments at the end, up to 1,024 bytes including `/` separators |

  A tail parameter name matches `[a-z][a-z0-9_]{0,31}`. `body` and `query`
  constraints are part of the match. In particular, issue edits, closes and reopens
  share a path and are distinguished by their body constraints.
- A GraphQL alternative is always `POST /graphql` on `api.github.com`. It matches
  the selected operation, the exact root field set (after fragment expansion and
  alias resolution) and the declared argument predicates. The HTTP path alone is
  not a match. See the wire contract for operation selection and payload validation.

Classification is the **set of kind IDs** whose matchers accept the request. The
only equivalent groups in this release are reads:

- `github.pr.review_threads`, `github.pull_request.queue_state.get`, `github.pulls.open`
  (GraphQL `query` rooted at `repository`);
- `github.review_thread.get`, `node_repository` (GraphQL `query` rooted at `node`).

An in-effect grant must hold an action containing any kind in that set for a raw
request, or an action containing the exact kind named by a named call. An empty
match set, or a non-equivalent overlap, denies the request. A write matches at
most one kind. Classification does not widen named resource rules: for example,
only the named `node_repository` lookup can use the whole binding, and REST kinds
without an owner and repository in the URL do not gain HTTP broker routing. The
existing ownership and repository checks still apply.

## Regeneration

The generator loads the same typed release definitions the vault uses to derive
and check signed policies. From the repository root:

```sh
CK_EMIT_GITHUB_VOCABULARY=1 cargo test --locked -p credentials-core --features test-support --lib regenerates_github_vocabulary_v1
```

Without the environment variable, the test compares both generated files byte
for byte. The v1 release is pinned; publish a new vocabulary version rather than
rewriting a published sample when the rules change.
