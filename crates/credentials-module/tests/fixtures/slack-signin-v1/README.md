# Slack sign-in samples (v1)

These samples come from the vault's desktop login handlers and the `ck auth login`
CLI. The tests stand in for Slack's token endpoint with synthetic app, workspace,
and user IDs. The recorded browser URLs replace random state, PKCE challenges, and
the desktop loopback port with fixed placeholders. No client secret, token, or
authorization code is recorded.

- `desktop.json`: loopback start and watch, first sign-in without rotation,
  re-sign-in with rotation, refusal cases, and connector inventory.
- `cli-human.txt`: first sign-in with a supplied client ID and secret file.
- `cli-json.json`: offline re-sign-in reuses the saved client and adds a scope.
- `cli-refusal.json`: Slack omitted a previously granted scope; no update was saved.

Generate the desktop sample first, then the CLI samples and `SHA256SUMS`:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum slack_desktop_wire_samples_and_refresh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --test login_oracle slack_cli_samples_and_offline_client_reuse
```
