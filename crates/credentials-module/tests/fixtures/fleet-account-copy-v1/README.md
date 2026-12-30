# Fleet account copy v1 samples

These are synthetic `fleet.list` replies from the daemon's routed handler. Connected
Devices first reads a named fleet with no account, then reads it after the vault
has stored the confirmed account. Entorhinal reads the same fleet without that field.
The existing `fleet-scope-v1` recordings are unchanged.

Run on the Linux build server:

```sh
cargo test --locked -p claustrum-daemon --features credentials-core/test-support --lib \
  fleet_list_account_copy_samples_pin_the_two_callers
```

Set `CK_EMIT_FLEET_ACCOUNT_COPY_SAMPLES=1` to regenerate `cases.json`.
