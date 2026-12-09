# Desktop recovery status and repair samples (v1)

These are JSON frame bodies from the module's desktop request handlers, without
transport headers or trailing newlines. `*.request.json` are Requests;
`*.operator_carrier_required.json` are classless route Errors on an unstamped
route. The other results are Responses on an Alfonso Desktop route.
`unreadable-replace.prompt.json` is the computer check sent to the supervisor.

The test uses a fixture vault and checks the live timestamps before replacing
`vault_opened_at_ms` with `1800000000000`, a non-null `kept_at_ms` with
`1800000000001` and a non-null `passkey_file_made_at_ms` with `1800000000002`.
The unreadable replacement samples substitute the same request id, new key id,
expiration and `<recovery-words>` marker as the creation set.
Generated words are not saved. The kept id in status is from a test-only key.

- `status.kept-agreeing.json`: a readable kept key matches the key reported by one verified peer; no fleet conflict.
- `status.this-computer-differs.json`: a readable kept key differs from the fleet key; no fleet conflict.
- `status.passkey-file-made.json`: a passkey file was made on this computer for the readable kept key. The date does not say whether the file was saved or still exists.
- `status.passkey-file-older-key.json`: a file was made for a previous key, but none has been made for the readable kept key.

`status.kept.json` also shows the differing case.

`unreadable-replace.prepare.json` and `unreadable-replace.recovery_key_changed.json`
supersede `prepare.recovery_key_unreadable.json` and
`confirm.recovery_key_unreadable.json` from [the creation set](../recovery-create-desktop-v1/),
respectively. The original files remain pinned as historical wire samples.

Verify with `sha256sum -c SHA256SUMS` from this directory. The
`desktop_recovery_status_samples_match_the_handlers` test checks the exact
bytes and digests. To regenerate intentionally:

```sh
CK_EMIT_RECOVERY_STATUS_FIXTURES=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum desktop_recovery_status_samples_match_the_handlers
```
