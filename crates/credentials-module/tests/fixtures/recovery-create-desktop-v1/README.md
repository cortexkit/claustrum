# Desktop recovery-key creation samples (v1)

These are JSON frame bodies from a live `ck-claustrum` run, without transport
headers or a trailing newline. `prepare.request.json` and `confirm.request.json`
are `Request` bodies; `*.operator_carrier_required.json` are classless route
`Error` bodies from an unstamped route. The other wire samples are `Response`
bodies from a route stamped `operator_app: alfonso-desktop`. The test's stand-in
supervisor answers `operator.confirm`; decline and unavailable samples show
`person` and `no_presence`, respectively. `confirm.request_unknown.json` records
a repeat of the successful confirm.

The test checks the live response fields, including both ids, the words and
their derived id, and the expiration. It never writes the generated words as
a fixture. Only these run-specific fields are substituted:

| Body | Fields substituted |
|---|---|
| `prepare.success.json` | `request_id` (`00000000000000000000000000000001`), `recovery_key_id` (`00000000000000000000000000000002`), `words` (`<recovery-words>`), `expires_at_ms` (`1800000600000`) |
| `confirm.request.json` | `request_id` and `recovery_key_id` (same placeholders) |
| `confirm.success.json` | `recovery_key_id` (same placeholder) |

`words-to-id.json` pairs the public [recovery-key-v1 test vector's words](../../../../credentials-core/tests/vectors/recovery-key-v1/)
with their actual recovery key id. It is not a wire frame or a usable backup;
never use these public words for a real vault.

Verify the digests with `sha256sum -c SHA256SUMS` from this directory. The
`desktop_recovery_create_samples_match_the_live_daemon` integration test checks
the exact bytes and digests, and checks that every captured refusal has a row in
the wire contract. To regenerate the samples intentionally, run on Unix:

```sh
CK_EMIT_RECOVERY_CREATE_FIXTURES=1 cargo test --locked -p credentials-module --features test-support --test recovery_create_transcripts desktop_recovery_create_samples_match_the_live_daemon
```
