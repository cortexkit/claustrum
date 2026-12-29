# Signing in again with another account (v1)

These samples show what the app gets when a person signs in again under an id that
holds another account. They come from the vault's real `login.start`, `login.watch`,
`login.complete` and `connectors.list` handlers. The tests stand in for Google with
synthetic tokens and email addresses. No token or authorization code is recorded.

In each case, `params` are the parameters of `login.start`, `wire` has its reply, the
watch frames and the reply of `login.complete`, and `connectors_before` and
`connectors_after` are the rows of `connectors.list` around the second sign-in.

| Case | What happens |
|---|---|
| `other_account` | The second sign-in is another account. The session ends with `account_changed`, and nothing is saved. Show the person `message`, ask whether to replace the login, and start the sign-in again with `replace_account: true` after a yes. `detail` has the names for a question of your own. |
| `other_account_allowed` | The same with `replace_account: true`. The new account is saved. The handles and permissions stay; the plan of the old account is gone. |
| `same_account` | The same account: saved without a question. |
| `new_account_unknown` | Google didn't say whose account the new sign-in is. There is nothing to compare, so it is saved, and the row keeps the known account. |
| `saved_account_unknown` | The saved sign-in doesn't say whose it is, and the new one does. The session ends with `account_changed`, too, with `difference: "saved_unknown"`. |
| `saved_account_unknown_allowed` | The same with `replace_account: true`. The new sign-in is saved with its account, so the next one has something to compare. |
| `both_accounts_unknown` | Neither says whose it is. There is nothing to compare, so the new one is saved. |
| `refusals` | `replace_account` without `replace: true`, for an API key, or as `null`: `invalid_params`, before anything starts. |

`replace_account` counts for one session. `false` is the same as leaving it out.

The same rule holds for every sign-in of the app, with Google Workspace and Slack. For
Claude, another organization of the same person counts as another account, and for ChatGPT
another workspace or another person in the same workspace. If one of the two sign-ins
doesn't name the organization or the person, it is saved without a question.

Fixed values replace the random `state`, `incarnation`, `added_at_ms` and
`signed_in_at_ms`.

Regenerate `cases.json` and `SHA256SUMS` from the repository root:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --features test-support --lib account_change_samples_are_producer_generated_and_pinned
```
