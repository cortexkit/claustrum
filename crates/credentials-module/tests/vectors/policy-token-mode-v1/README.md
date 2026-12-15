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
| `grants_once_approval_unavailable` | A request carrying a once-approval proof (the `approval_request_id` and `request_sha256` pair from an approved `policy.request_action`, both well formed) returns `once_approval_unavailable`: only `policy` mode accepts these proofs. |
| `grants_scope_unavailable` | The GitHub App lacks a required permission; returns `policy_token_scope_unavailable`. |

From the repository root, regenerate `cases.json` and `SHA256SUMS` with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support \
  --bin ck-claustrum policy_token_mode_samples_regenerate_byte_for_byte
```

Without `CK_EMIT_SECRET_VECTORS=1`, the test verifies the checksum of the pinned transcript
and compares its bytes with a fresh recording.
