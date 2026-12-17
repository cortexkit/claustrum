# Google Workspace sign-in, version 1

These samples use an in-process Google stand-in, synthetic ids and tokens, and
the real vault and `ck auth` handlers. No browser opens and no request reaches
Google. The authorization URL retains its actual scope, PKCE method, offline and
consent parameters. Only the ephemeral state, challenge and loopback port are
substituted; the inventory's generated time and incarnation are also fixed.

- `desktop.json`: `login.start`, callback acceptance and watch frames for an
  initial Gmail sign-in and adding Calendar scopes to the same id without sending
  the client fields again. The refusals include unticking Calendar during that
  re-consent. It also shows both scope listings and the scoped access-token reply.
- `cli-human.txt`: initial interactive-style output with a synthetic client.
- `cli-json.json`: CLI re-consent using the sealed client on a stopped daemon.
- `cli-refusal.json`: invalid scope refused before browser authorization.

Regenerate both groups in order:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module \
  --features test-support --bin ck-claustrum workspace_desktop_wire_samples_and_read_scope_parity
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module \
  --features test-support --test login_oracle workspace_cli_output_samples_and_offline_client_reuse
```

Without the flag, those tests compare the produced bytes and check `SHA256SUMS`.
