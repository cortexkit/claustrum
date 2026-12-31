# Recovery lock v1 samples

`samples.json` records requests and replies from a running vault with a synthetic
account and deterministic test recovery keys. The `recovery.lock_sync` cases show
empty history with a null copy key, a signed offer, and all four reply states.
The `status` objects contain just the three recovery coverage members, which the
test compares across `recovery.status` and signed `admin.status`. The terminal
confirmation sample shows the decoded signed body (not the nonce or MAC), its
success reply, and the status after the waiting question has cleared.

From the repository root, regenerate with:

```sh
CK_EMIT_RECOVERY_LOCK_FIXTURES=1 cargo test --locked -p credentials-module --features test-support --test recovery_derived_key recovery_lock_wire_samples_match_the_live_daemon
```

The same test without the environment variable compares every sample byte and
`SHA256SUMS`. Do not edit the generated files by hand.
