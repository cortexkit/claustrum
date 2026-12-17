# Google Workspace scoped identity, version 1

`list-scoped.json` records a `credential.list_scoped` request and response from a
reader with connector-category `list` and `read` grants. The two Workspace rows
come from real sign-ins against synthetic Google responses:

- `oauth:google-workspace` has the fixture Google subject as `account_id` and a
  verified `email`.
- `oauth:google-workspace:unverified` has a different fixture subject, but no
  `email` member because the userinfo response said `email_verified: false`.
  Workspace email is absent unless Google verifies it.
- `oauth:notion` is a synthetic hosted MCP OAuth record, included for contrast;
  it has neither identity member.

Credential `incarnation` values (instance identifiers) and creation times are
fixed for reproducibility. No real account, browser, or Google service is used.
Regenerate and pin the recording with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module \
  --features test-support --bin ck-claustrum workspace_scoped_identity_samples
```

Without the flag, the test compares the recording and `SHA256SUMS` byte for byte.
