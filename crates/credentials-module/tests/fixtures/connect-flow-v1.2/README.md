# Connect flow v1.2 replacement samples

Both cases begin with an approved `connect_ref` and two API keys for the same
provider. The tests drive the real phone deposit, terminal admin, and flow
approval and key release handlers. The sample records the admin operation's mode, target, and
result, not its authenticated body or MAC.

- `confirmed-replacement.json`: the computer confirms carrying the existing
  automation. A fresh by-provider request from another automation gets a `cred`
  statement for the bound key, not `entry_choice_required`. The original flow
  releases the new bytes without another approval.
- `unavailable-replacement.json`: the computer reports `no_presence`. The key
  is replaced, the automation waits for approval, and the next by-provider
  request gets `entry_choice_required` with both candidates.

Credentials and nondeterministic values are replaced by named placeholders.
They describe the wire fields, not envelopes or keys to replay.

From the repository root, regenerate the samples and checksums with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum -- flow_pin_carry
(cd crates/credentials-module/tests/fixtures/connect-flow-v1.2 && LC_ALL=C shasum -a 256 README.md *.json > SHA256SUMS)
```
