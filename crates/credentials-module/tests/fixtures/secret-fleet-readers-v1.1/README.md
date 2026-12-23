# Fleet secret permissions reader samples, v1.1

This set records the live cases described in [v1](../secret-fleet-readers-v1/README.md).
In the approval, removal and switch recordings, the vault's member remains
`fed-computer:0000000000000000000000000000000a`; grants and revokes target machine
`0000000000000000000000000000000b`. The flow request rig uses member
`fed-computer:deadbeef100000000000000000000000` and machine
`deadbeef200000000000000000000000`.

`flow-requests.json` records `declared` and `undeclared-refused` in fleet mode, and
`connection-item` and `member-present` in forwarded mode. See
[connect-flow-v2.1](../connect-flow-v2.1/README.md) for the fleet connection cases that
supersede the fleet v1 connection cases.

In `card-answers.json`, `after.use` is the status of the next `secret.use`, or its refusal
code. After `decline` that is `pending_limit`: for 60 seconds the vault files no new card
for the same Fonso and secret.

Regenerate the samples and pin their checksums:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum reader_samples
(cd crates/credentials-module/tests/fixtures/secret-fleet-readers-v1.1 &&
  sha256sum approve-envelopes.json card-answers.json flow-requests.json removals.json switch-cards.json > SHA256SUMS)
```

The recordings keep the exact bytes from one run. Without the environment variable,
the tests verify those bytes against `SHA256SUMS` and compare the live replies with the
stored shape, normalizing ids, times, signatures and hashes that vary between runs.
