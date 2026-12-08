# Passkey recovery wire samples (v1)

These are JSON frame bodies from a live `ck-claustrum` run, without transport
headers or a trailing newline. `prepare.request.json` and `seal.request.json`
are `Request` bodies; `*.operator_carrier_required.json` are route `Error`
bodies from an unstamped route. All other JSON files are `Response` bodies on
the stamped desktop route. The decline and unavailable samples show the person
declining and no presence provider being available, respectively. The
`seal.request_unknown.json` sample is the result of retrying a declined seal.

The vault keeps the public recovery-key-v1 test key (`00` through `1f`) and the
seal request uses the passkey vector's credential id. The test validates the
live expiration and opens the live sealed file before substituting only these
fields:

| Body | Fields substituted |
|---|---|
| `prepare.success.json` | `request_id` (fixed placeholder), `expires_at_ms` (fixed time), `prf_input_b64url` (passkey vector input) |
| `seal.request.json` | `request_id` (same placeholder), `prf_output_b64url` (passkey vector output) |
| `seal.success.json` | `file_b64url` (passkey vector file bytes) |

The sample file opens with the sample PRF output; neither is production key
material. The read-only, deterministic file vectors are in
[`credentials-core/tests/vectors/recovery-passkey-v1`](../../../../credentials-core/tests/vectors/recovery-passkey-v1/).

Verify the digests with `sha256sum -c SHA256SUMS` from this directory. The
`passkey_wire_samples_match_the_live_daemon` integration test checks the exact
bytes and digests. To replace the wire samples intentionally, run:

```sh
CK_EMIT_RECOVERY_PASSKEY_FIXTURES=1 cargo test --locked -p credentials-module --features test-support --test recovery_passkey_wire passkey_wire_samples_match_the_live_daemon
```
