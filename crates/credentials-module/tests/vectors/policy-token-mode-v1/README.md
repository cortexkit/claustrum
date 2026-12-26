# Vault policy-token mode samples

`cases.json` records `credential.policy_token` requests and replies through the real vault
handler on the `reserved:aft` route. Each case records its name, method, route, time in
milliseconds, request params, response frame kind, and response body. The generator sets
the authorization mode through the test-only store setter and uses a fake GitHub provider
that returns synthetic tokens. All refusals in this pack are response frames, not transport
errors.

| Case | Outcome |
| --- | --- |
| `policy_mint` | A request for the active policy version mints a token. |
| `policy_without_version` | Omitting `policy_version` returns `policy_version_not_active`. |
| `policy_needs_reauth` | The GitHub App credential needs reauthorization; returns `needs_reauth`. |
| `grants_mint` | A matching fleet grant mints a token without `policy_version`. |
| `grants_not_in_effect` | The requested repository has no matching grant; returns `grant_not_in_effect`. |
| `grants_paused` | Pausing the fleet blocks an otherwise matching grant; returns `grant_paused`. |
| `grants_action_required` | Omitting both action fields returns `action_required`. |
| `grants_scope_unavailable` | The GitHub App lacks a required permission; returns `policy_token_scope_unavailable`. |

The once-approval refusal case was removed with `policy.request_action` and `policy.approve_action`.

This set doesn't change any more. From the repository root, compare it with fresh replies of
the real handler:

```sh
cargo test --locked -p claustrum-daemon --features test-support \
  --lib policy_token_grants_samples_match_the_published_cases
```
