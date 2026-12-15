# Connect flow v1.3 pending-request conflict sample

`pending-grant-conflict.json` records two calls to the flow approval request
handler for two saved keys of one provider. The first call creates a pending
request; the second refuses with `grant_conflict` for the same flow identity,
while the caller is still building the install card. The refusal creates no
request or grant.

Nondeterministic values are replaced by named placeholders. They describe the
wire fields, not envelopes or keys to replay.

From the repository root, regenerate the sample and checksums with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum -- connect_flow_pending_grant_conflict_sample
(cd crates/credentials-module/tests/fixtures/connect-flow-v1.3 && LC_ALL=C shasum -a 256 README.md *.json > SHA256SUMS)
```
