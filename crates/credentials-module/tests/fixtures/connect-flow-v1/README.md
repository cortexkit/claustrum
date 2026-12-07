# Connect flow samples

- `connect-describe.json` records catalog-only replies and routing and grammar
  refusals from the phone and trusted desktop handlers.
- `provider-flow.json` records approval requests for a connection card and an
  exact entry, release before and after the card is bound, and the phone deposit
  that binds it. The statement vectors in
  `crates/credentials-core/tests/vectors/secret-flow-credential-v1.json` pin the
  canonical signed bytes separately.
- `provider-refusals.json` records the approval and release refusals for catalog
  lookup and target rules, entry choice, grant conflicts, key replacement and
  temporary key unavailability.
- `token-flow.json` records App Store Connect releases with and without a query
  and the scope-size and rate-limit refusals. The tests verify each token's
  signed scope before replacing the token and query with placeholders.
- `batch-*.json` records the trusted desktop's `secret.approve_batch` success
  and refusals, including an item that became stale during confirmation.

The tests drive the real handlers, substitute named placeholders for credentials
and nondeterministic values, and compare the produced bytes to the fixtures.
Placeholders describe the wire fields; they are not envelopes or keys to replay.

From the repository root, regenerate the samples and checksums with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum -- phone_key_deposit_binds connect_describe_samples connect_flow_token_release_samples flow_refusal_samples desktop_approval_batch
(cd crates/credentials-module/tests/fixtures/connect-flow-v1 && LC_ALL=C shasum -a 256 README.md *.json > SHA256SUMS)
```
