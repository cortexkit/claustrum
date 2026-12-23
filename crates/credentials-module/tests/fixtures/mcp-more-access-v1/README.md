# Asking an MCP server for more access (v1)

These samples come from the real `login.start`, `login.watch`, `login.complete`,
`connectors.list` and `credential.list_scoped` handlers with a stand-in
authorization server. No browser opens and no request leaves the process. No
token or authorization code is recorded.

Two row members are new in both listings:

- `scopes`: what the server granted to an MCP sign-in, sorted and without
  duplicates. It is the same member that Google Workspace and Slack rows have.
  Absent when the vault doesn't know the grant.
- `signed_in_at_ms`: when a person's sign-in was saved, in Unix milliseconds. A
  token renewal raises `record_version` and leaves this value alone, so a changed
  value means that the person signed in again. Absent when unknown.

Fixed values replace what differs between runs: the session id, the random state,
the PKCE challenge and the loopback port in browser URLs, `incarnation`,
`added_at_ms`, and the time of each sign-in (one minute apart). `view` and
`version` are the handlers' own digests over the fixed values.

A sign-in case has the `login.start` request and reply, `requested_scope` (the
`scope` of the browser URL), `token_reply_scope` (what the stand-in's token reply
named, `null` if it left the member out), the terminal event of `login.watch`, and
the complete listing results before and after.

| Case | Shows |
|---|---|
| `first_sign_in_scope_named` | The server grants something else than was requested; the rows show the grant. |
| `first_sign_in_scope_left_out` | The reply has no `scope`, so the grant is the request (RFC 6749 section 5.1). |
| `first_sign_in_scope_unknown` | Nothing was requested and nothing named: no `scopes`. |
| `old_record` | A sign-in from before this change: neither member. |
| `more_access_added` | `login.start` with `scopes`; the request is the recorded grant plus `scopes`, and all of it is granted. |
| `more_access_saved_without_the_new_scope` | The person didn't allow the new scope. Nothing old is missing, so the sign-in is saved; compare `scopes` with what was missing. |
| `more_access_lost_an_old_scope` | `scope_not_granted` with the lost scopes. The old sign-in stays, and both listings are unchanged. |
| `more_access_on_an_old_record` | Without a recorded grant, the request is what an ordinary sign-in requests plus `scopes`. |
| `repeated_sign_in_with_fewer_scopes` | Without `scopes`, a repeated sign-in may end with fewer. |
| `refresh_without_scope` | A renewal: only `record_version` changes in `credential.list_scoped`; its `view` and all of `connectors.list` stay the same. |
| `refresh_naming_scope` | A renewal whose reply names a `scope`: that is the grant from then on. |
| `refuse_*` | Each refusal at start, before any request to the server. |

Not recorded because of their size, both `invalid_params`: more than 512 names,
and names of more than 16 KiB together.

Regenerate `cases.json` and `SHA256SUMS` from the repository root with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module \
  --features test-support --bin ck-claustrum \
  mcp_more_access_samples_are_producer_generated_and_pinned
```

Without the flag, the test compares the produced bytes and checks `SHA256SUMS`.
