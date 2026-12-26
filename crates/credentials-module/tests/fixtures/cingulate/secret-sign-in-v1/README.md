# Signing in with a saved login (0.87.0)

When a person allows a saved login, the yes can also cover pressing the website's sign-in
button. Then nobody is asked a second time. These samples show such cards, recorded from
the real consent handler. The rules are in
[consent-phone-v2](../../docs/contracts/consent-phone-v2.md#signing-in-with-a-saved-login-0870)
and [grant-payload-v2](../../docs/contracts/grant-payload-v2.md#signing-in-with-a-saved-login-0870).
`catalog.list` advertises them with `secret-sign-in/v1`.

| File | Contents |
|---|---|
| `permission-card.json` | A `grant` card for a Fonso: "Once" and "For a day" sign the vault's statement, "Until you revoke it" signs a permission. |
| `worker-card.json` | A `secret_use` card for a worker. It has only the statement, because a worker gets no lasting permission. |
| `refusals.json` | Filings that Approvals refuses. Nothing is stored. |

The two card files hold the card for `paired-phone`, `paired-desktop` and `local-desktop`:

- `file`: the vault's `consent.request`;
- `get`: the card in the app;
- `answers`: for each choice the app's `answer`, and in `requester_get` what the vault reads
  afterwards;
- `app_without_the_feature`: the same card for an app that doesn't declare `secret-sign-in`.
  Its yes is refused and the card stays open. Its Decline works.

Every exchange is `{method, params, reply}`, and `reply` has the handler's answer under
`result` or the refusal under `error`.

`permission_line` in `permission-card.json` is what `permission_lines` of `cingulate-grant`
says about the permission. It is not part of a reply:

```text
Cedar may sign in to https://login.example.test with the secret example-login.
```

## Refusals

| Case | What is wrong |
|---|---|
| `only-the-row-signs-in` | The row has `sign_in`, but the statement beside it doesn't say so. |
| `only-the-statement-signs-in` | The other way round. |
| `both-actions-in-one-row` | `sign_in` stands beside `use` instead of in its place. |
| `row-for-an-api-key` | An API key has no page to sign in on. |
| `statement-says-false` | The member is written with `false`. It has to be left out. |
| `worker-statement-for-an-api-key` | The statement of an API key has the member. |

All names, ids and keys are invented. The signing keys are made from fixed numbers and
belong to no device; both paired devices use the same one. To regenerate the files and
`SHA256SUMS`, run:

```sh
cargo run -p cingulate-vectors --example generate_secret_sign_in_vectors --locked
```

Append `-- --check` to compare without writing.
