# Fleet scope v1 samples

`cases.json` is the proposed `fleet-scope-v1` tagged set. Each case records the
reserved caller, method, parameters, and response. The producer executes the
real fleet handlers against two encrypted test vaults, with a stubbed
`callosum.peer_keys_read`. The requests use synthetic test data only.

Cases run in order on vault B. It starts unnamed, names itself, commits its
own epoch 1 and imports fleet A's epochs 1 and 2 as a held fleet. The status and
open cases select A while B is still current. The batch opens records from
both A epochs; selecting an unknown fleet instead refuses the whole call.
Prefrontal and Magic Context cannot list fleets or pass a fleet selector to
open or open_batch.

Before adoption, B mints a pending epoch and discards it after the pending
refusal. It then uses a Self id not in A to observe the membership refusal and
restores its original Self id before adopting A. After adoption it drops its
old fleet. A `response.transport_error` identifies the protocol error payload
for the handler's `InvalidParams` outcome, not a result or captured frame.

## Verify or regenerate

On the Linux build server, run:

```sh
cargo test --locked -p credentials-module --features credentials-core/test-support \
  --test fleet_epoch_vectors fleet_scope_samples_are_producer_generated_and_pinned
```

The test compares the generated JSON and checksums to the committed files. To
regenerate intentionally, set `CK_EMIT_FLEET_SCOPE_VECTORS=1` on that command
and return `cases.json` and `SHA256SUMS` from the build-server job. The producer
re-encapsulates the real join wrap with fixed synthetic HPKE (hybrid public-key encryption) input for a stable
import request. It replays the committed batch's two production-sealed records;
only an emission without `cases.json` draws new seal nonces. The other fleet
sample sets are not inputs and are not rewritten.
