# Connect flow v1.1 samples

These samples add shared `connect_ref` cases to `connect-flow-v1` without
changing those published samples:

- `before-deposit.json`: two flows get `connect` statements for the same
  `connect_ref`. Both approved flows can release the key after a single deposit
  binds that reference.
- `live-binding.json`: after a second key is added for the same provider, a
  later flow using the same `connect_ref` gets a `cred` statement for the bound
  key and can release it once approved.
- `replaced-binding.json`: after the bound key is overwritten in the store,
  the later flow gets `entry_choice_required` with both candidates.

The tests drive the real handlers, substitute named placeholders for credentials
and nondeterministic values, and compare the produced bytes to the fixtures.
Placeholders describe the wire fields; they are not envelopes or keys to replay.

From the repository root, regenerate the samples and checksums with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum -- connect_flow_shared_ref
(cd crates/credentials-module/tests/fixtures/connect-flow-v1.1 && LC_ALL=C shasum -a 256 README.md *.json > SHA256SUMS)
```
