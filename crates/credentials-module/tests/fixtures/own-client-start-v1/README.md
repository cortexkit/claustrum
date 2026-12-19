# Own-client `login.start` samples (v1)

These samples come from the real trusted-desktop `login.start` handler with
in-process Google and Slack stand-ins. They pin the request parameters used by
Sign-ins & keys and Catalog's Connect, which share this wire method, together
with the start reply and the terminal watch event when the sign-in completes.
All ids, clients, tokens and provider replies are synthetic. No browser opens
and no request reaches Google or Slack.

`cases.json` records `client_secret` as the fixed placeholder
`<client-secret>` instead of the value sent to the handler. No client secret,
access token, refresh token or authorization code is recorded. Browser URLs
replace only the random state, PKCE challenge and loopback port with fixed
placeholders. Input refusals happen before a browser session or provider I/O.

The cases are:

- `google-workspace_new_id`: a new id with both client fields and Gmail scope,
  accepted and completed.
- `google-workspace_replace_reuse`: replacement with both client fields omitted,
  reusing the saved client and adding Calendar scope.
- `google-workspace_client_mismatch`: replacement with a different client pair,
  refused with terminal reason `client_mismatch`.
- `google-workspace_scope_not_granted`: completion without the requested Drive
  scope, refused with `scope_not_granted` and `missing_scopes`.
- `google-workspace_partial_client`: only `client_id`, refused with
  `invalid_params`.
- `google-workspace_new_id_without_client`: a new id without either client
  field, refused with `invalid_params`.
- `google-workspace_connect_ref`: an otherwise valid first sign-in carrying
  `connect_ref`, refused with `invalid_params`.
- `slack_new_id`: a new id with both client fields and `search:read`, accepted
  and completed.
- `slack_replace_reuse`: replacement with both client fields omitted, reusing
  the saved client and adding `channels:read`.
- `slack_different_client`: replacement with a different client pair, refused
  with terminal reason `client_mismatch`.
- `slack_missing_scope`: completion without `files:read`, refused with
  `scope_not_granted` and `missing_scopes`.
- `slack_partial_client`: only `client_id`, refused with `invalid_params`.
- `slack_new_id_without_client`: a new id without either client field, refused
  with `invalid_params`.
- `slack_connect_ref`: an otherwise valid first sign-in carrying `connect_ref`,
  refused with `invalid_params`.
- `anthropic_client_fields`: client fields on a provider that is not own-client,
  refused with `invalid_params`.

Regenerate `cases.json` and `SHA256SUMS` from the repository root with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module \
  --features test-support --bin ck-claustrum \
  own_client_start_samples_are_producer_generated_and_pinned
```

Without the flag, the test compares the produced bytes and checks `SHA256SUMS`.
