# Vault policy-token scope-reason samples

`cases.json` records `credential.policy_token` requests and replies through the real vault
handler on the `reserved:plexus` route, with the same entry shape as
[`policy-token-mode-v1`](../policy-token-mode-v1/): `name`, `method`, `route`, `at_ms`,
`params`, `frame` and `body`. The generator uses a fake GitHub provider that returns
synthetic installation records and synthetic 422 exchange replies, and pins the vault clock
to `20` ms. All cases are response frames with `result.error`, never transport errors, and
none of GitHub's reply text reaches them.

Every case here goes through a real narrowed mint whose token exchange GitHub answered
with **422**. `reason` and `missing` are never produced from GitHub's `message` or `errors`
text, only by comparing the requested permissions with the installation's `permissions`
already read during that mint.

| Case | Installation `permissions` | Requested permissions | Outcome in `result.error` |
| --- | --- | --- | --- |
| `permission_not_granted_one_missing` | `{"metadata":"read","contents":"read"}` (`github.actions.run.rerun` scope) | `actions: write` | `reason: "permission_not_granted"`, `missing: ["actions:write"]` |
| `permission_not_granted_two_missing_one_held_lower` | `{"pull_requests":"read","metadata":"read"}` (`add_issue_comment` scope) | `issues: write`, `pull_requests: write` | `reason: "permission_not_granted"`, `missing: ["issues:write","pull_requests:write"]` (sorted; `issues` absent, `pull_requests` held below `write`) |
| `repository_not_accessible` | `{"issues":"write","pull_requests":"admin","metadata":"read"}` | `issues: write`, `pull_requests: write` | `reason: "repository_not_accessible"`, no `missing` (`pull_requests` held at `admin` covers `write`) |
| `installation_permissions_unreadable` | omitted from installation reply | `issues: write`, `pull_requests: write` | plain form: neither `reason` nor `missing` |

`level` ranks are `read` (0) < `write` (1) < `admin` (2): an installation holds a requested
permission when its level ranks at or above the requested level. `missing` names each
unheld requested permission as `<permission>:<requested level>` and is sorted as strings;
it appears only together with `reason: "permission_not_granted"`.

Neither member appears (today's plain form) when the installation's `permissions` is
missing or unreadable (not an object whose values are all `read`, `write` or `admin`), or
when `policy_token_scope_unavailable` comes from another cause: a kind that needs no
permission, a scope change caught before handoff, a local scope-shape check, or any
exchange answer other than 422 (`403`, `5xx`, transport failure all give `github_unavailable`
and never a `reason`). A refusal from a shared mint carries the same members to every
caller waiting on that mint.

## Relation to `policy-token-mode-v1`

`policy-token-mode-v1` is unchanged and stays pinned byte for byte. Its
`grants_scope_unavailable` case is kept as the **old plain form** recorded before `reason`
and `missing` existed: for that fixture the installation holds every requested permission,
so the real handler no longer emits the plain form there and now answers
`reason: "repository_not_accessible"` instead. The `policy_token` sample test verifies the
whole `policy-token-mode-v1/cases.json` checksum, pins `grants_scope_unavailable`'s old body
explicitly, and compares fresh recordings against the remaining live-produced cases.
`credential.installation_repositories` and `manifest.propose_groups` (bot cards) are not
affected by `reason` or `missing`.

## Verify or regenerate

`SHA256SUMS` holds the SHA-256 of `cases.json` (`<hex>  cases.json`). From the repository
root, verify both files against a fresh recording from the real handler:

```sh
cargo test --locked -p credentials-module --features test-support \
  --bin ck-claustrum policy_token_scope_reason_samples_match_the_published_cases
```

Set `CK_EMIT_SECRET_VECTORS=1` for the same command to write `cases.json` and `SHA256SUMS`
from a fresh recording (never hand-edit `cases.json`):

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support \
  --bin ck-claustrum policy_token_scope_reason_samples_match_the_published_cases
```
