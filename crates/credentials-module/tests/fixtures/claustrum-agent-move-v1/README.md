# Claustrum agent-data/v1 wire samples

`samples.json` records the request and response bodies from Claustrum's participant
dispatch against separate copies of two vault stores, with an in-memory Backup and
Restore door. It includes a move with and without an App, abort before and after
import, an archive and its restore, and a restore without the archived epoch.
All agent IDs in the recordings are synthetic. `SHA256SUMS` pins the generated
recording, including the ciphertext digests from that run.

An App stream is randomly sealed at prepare, so the digest changes on each run.
The test checks that import returns the prepare digest before comparing the
recordings with those random digest fields normalized. Sample digests are the
actual digests from the recorded run, not placeholders.

Regenerate on Linux with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum agent_move_offline_copied_stores_and_recorded_client_samples
```
