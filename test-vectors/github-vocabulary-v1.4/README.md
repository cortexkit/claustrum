# GitHub vocabulary v1.4

Vendor `github-vocabulary.json` and pin its SHA-256 from `SHA256SUMS`. The file
is RFC 8785 canonical JSON, with no trailing newline. Its `kind` is
`github-vocabulary/v1.4`.

v1.4 publishes the rules release
[`cortexkit-defaults-2026.12.8`](../../crates/credentials-core/policy-defaults/github-2026.12.8.json)
(revision 11). Compared with [v1.3](../github-vocabulary-v1.3/README.md), it adds
six kinds with `class` `"denied"` and changes nothing else in `kinds`:

- `github.denied.access`
- `github.denied.hooks`
- `github.denied.runners`
- `github.denied.secrets`
- `github.denied.security_findings`
- `github.denied.traffic`

There is no new action, no new or changed group and no display text for these
kinds. Every action and group id, label, effect, definition and digest from v1.3
is unchanged, including `github.repo.read_other` and `github.group.read`.
A grant written under v1.3 therefore stays in effect as it is. v1.4 is the
version whose groups the vault writes into new grants, and the vault still
carries v1 through v1.4.

## The denied kinds

Each denied kind has `"approval":"none"`, `"class":"denied"`, `"consent":null`,
`"credential":null`, `"identity":"agent"` and `"ownership":null`, and no
`fallback` member. `credential` is null because rule-set validation requires a
denied kind to carry no credential: a denied kind names a refusal, never a
token to mint. Its `requests` holds only REST `GET` alternatives at
`api.github.com` with no `body` and no `query` member. With no `query` member on
a denied kind, every query parameter set fits it.

The paths under `/repos/{owner}/{repo}/` are (a trailing `{path*}` matches one or
more segments):

| Kind | Paths |
| --- | --- |
| `github.denied.secrets` | `actions/secrets` and `actions/secrets/{path*}`, `actions/organization-secrets`, `actions/variables` and `actions/variables/{path*}`, `actions/organization-variables`, `dependabot/secrets` and `dependabot/secrets/{path*}`, `codespaces/secrets` and `codespaces/secrets/{path*}`, `environments` and `environments/{path*}` |
| `github.denied.security_findings` | `secret-scanning/{path*}`, `code-scanning/{path*}`, `dependabot/alerts` and `dependabot/alerts/{path*}`, `security-advisories` and `security-advisories/{path*}`, `vulnerability-alerts`, `private-vulnerability-reporting` |
| `github.denied.access` | `collaborators`, `collaborators/{name}`, `invitations`, `keys` and `keys/{path*}`, `teams` |
| `github.denied.hooks` | `hooks` and `hooks/{path*}` |
| `github.denied.runners` | `actions/runners` and `actions/runners/{path*}` |
| `github.denied.traffic` | `traffic/{path*}` |

What a reader does with a denied kind:

1. Refuse before sending, whatever the query is, also when the fallback would
   fit. Match the request's method, host and path against the denied kinds
   (their query is unconstrained). If a denied kind fits, stop and refuse the
   read: do not send it and do not use `github.repo.read_other` for it, even
   when the query would not fit the ordinary kind that a person removed.
2. Never resolve a denied kind to an action or group. Each denied kind appears
   in `kinds` and in no action's `definition` and in no group. Do not build a
   singleton action for it. A caller that names a denied kind directly in
   `credential.policy_token` is refused too.
3. For any other request, resolve kinds as in v1.3: ordinary kinds first, then
   the fallback kind when no ordinary kind fits and no refused path applies.

Because `github.denied.access` names only `collaborators` and
`collaborators/{name}` (no tail), `GET /repos/{owner}/{repo}/collaborators/{user}/permission`
is not denied and still goes to the fallback, as do `actions/artifacts/{id}/zip`,
`tarball/{ref}`, `zipball/{ref}`, `installation`, `branches/...` and rule reads.

## The fallback kind and fallback action in grants

`github.repo.read_other` is unchanged from v1.3: it is still the single kind
with `"fallback": true`, and readers that refuse unknown members must accept it
and keep it when they recompute action digests.

The vault treats the action `github.repo.read_other` as granted for a bot and
repository only while every other action with effect `read` in a carried
version that has the same fallback action is also in effect there. Because v1.4
has the same read actions with the same digests as v1.3, v1.3 grants and v1.4
grants satisfy the same condition. See
[the v1.3 README](../github-vocabulary-v1.3/README.md#the-fallback-action-in-grants).

## Digests

Definition digests follow the
[v1 rule](../github-vocabulary-v1/README.md#definitions-and-digests), and group
digests follow the [v1.2 rule](../github-vocabulary-v1.2/README.md#group-digests).

## Regeneration

From the repository root:

```sh
CK_EMIT_GITHUB_VOCABULARY=1 cargo test --locked -p credentials-core --features test-support --lib regenerates_github_vocabulary_with_denied_kinds_v1_4
```

Without the environment variable, the test compares both generated files byte
for byte. Publish a new vocabulary version rather than rewriting a published
one.
