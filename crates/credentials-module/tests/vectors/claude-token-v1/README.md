# Claude token end-date samples

- `list-scoped.json` and `connectors-list.json` are Response bodies with a
  long-lived Claude login and a refreshing login. Only the long-lived row
  carries `token_ends_at_ms`. The scoped caller has `list` grants on both rows.
- `admin-status.json` is the Response body from `operator.op` (`admin.status`),
  before adding the scoped caller's grants. The active long-lived row has
  already passed its deadline and counts as ending soon.
- `cli-list.json` is the stdout of `ck auth list --json` against an offline vault.
- `login-done-fallback.json` is the terminal `login.watch` StreamData body after
  a synthetic short grant, sent through the real browser sign-in handler.

`SHA256SUMS` lists the five sample files; check them with `shasum -a 256 -c SHA256SUMS`.

The recorder fixes the inventory's random row incarnations before capture.
Route bodies are pretty-printed JSON; CLI stdout is pinned as emitted. The
tests compare the recorded bytes without updating the older sample sets.
Regenerate only these samples with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum claude_token_
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --test cli_list_json claude_token_list_json_sample_is_recorded_through_cli
```
