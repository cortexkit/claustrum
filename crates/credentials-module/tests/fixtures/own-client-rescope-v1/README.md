# Own-client sign-in again to add scopes (v1)

These samples come from the real trusted-desktop `login.start`, `login.watch`,
`login.complete` and `connectors.list` handlers with in-process Google and
Slack stand-ins. They show signing in again to an existing Google Workspace or
Slack account to add scopes: `login.start` with `replace: true`, no client
fields, and `scopes` naming only the new scopes. The vault reuses the sealed
client and asks for the union of the identity scopes (Google's `openid` and
`email`), the new scopes and every previously granted scope.

All ids, clients, accounts, tokens and provider replies are synthetic. No
browser opens and no request reaches Google or Slack. No client secret, access
token, refresh token or authorization code is recorded. Browser URLs replace
only the random state, PKCE challenge and loopback port with fixed
placeholders; listing rows replace only the random `incarnation` and the
wall-clock `added_at_ms`.

Each account already exists before the cases run (Workspace with `openid`,
`email`, Gmail send and Calendar events; Slack with `search:read` and
`channels:read`), created by a first sign-in with the person's own client that
is not recorded. Completed cases carry `authorize_url_scopes`: the authorize
URL's scope parameter (`scope` for Google, space-separated; `user_scope` for
Slack, comma-separated), so the requested union is visible.

For each provider (`google-workspace_*` and `slack_*`) the cases are:

- `added_scopes`: the account's `connectors.list` row before, the start with
  only the new scopes (Workspace: Tasks and Drive read-only; Slack:
  `users:read` and `files:read`), the authorize URL asking for the union, the
  `done` terminal event, and the row after listing the union.
- `scope_not_granted`: two more scopes requested, the provider grants neither,
  and the terminal event is `failed` with reason `scope_not_granted` and the
  sorted `missing_scopes`. The row after equals the row before.
- `account_changed`: one more scope requested, the provider signs in as a
  different account (another Google `sub`, another Slack team), and the
  terminal event is `failed` with reason `account_changed`. The row after
  equals the row before.
- `scope_not_allowed_malformed`: a malformed scope string, refused at start
  with `scope_not_allowed`.
- `scope_not_allowed_over_64`: new scopes that are within the 64-scope limit
  on their own (with Google's identity scopes) but exceed it once the granted
  scopes are added (65 in the union), refused at start with
  `scope_not_allowed`.
- `not_found`: a replacement naming the provider, without client fields, on an
  id with no record, refused at start with the uniform `not_found`.
- `not_found_by_id`: the same request without `provider` (signing in again by
  id), refused at start with the uniform `not_found`.
- `login_port_busy`: the rescope start while another program holds the
  loopback port, refused at start with `login_port_busy`.

The start refusals happen before a browser session or provider I/O and leave
the account unchanged.

Regenerate `cases.json` and `SHA256SUMS` from the repository root with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module \
  --features test-support --bin ck-claustrum \
  own_client_rescope_samples_are_producer_generated_and_pinned
```

Without the flag, the test compares the produced bytes and checks `SHA256SUMS`.
