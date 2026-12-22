# Durable grant revoke v1 producer samples

`cases.json` records authenticated requests and the confirmation bodies the vault
publishes to a scripted peer on the original box account. The subjects omit the
account prefix (`ck.{acct}.`). All identities are synthetic. Each sample checks
that the vault acknowledges only after the peer supplies a publish receipt.

| Case | What it shows |
| --- | --- |
| `local`, `kept_regranted` | A delayed local removal revokes the old row but preserves a newer incarnation; the informational grant time is not the cutoff. |
| `reviewed_no_match` | A reviewed pair with no matching record and no effective sibling confirms `not_found` without fleet metadata. |
| `reviewed_queue_proof` | The vault confirms a reviewed removal with a reference after matching queue acceptance. |
| `unsupported_targets` | A reviewed pair that lists multiple machines is narrowed locally without issuing a record. |
| `signer_refused`, `machine_changed`, `fleet_changed` | Each terminal queue invalidation confirms the original local outcome without a record reference. |
| `recovery_reset` | Recovery of a committed local narrowing abandons the unproved submission. A redelivery confirms the original outcome and time, without queue proof. |

The test checks the actual published confirmation, including the stored
application time and (where applicable) intent reference. The checked-in sample
then substitutes fixed values for the wall clock and randomized intent reference.
Regenerate both `cases.json` and `SHA256SUMS` with:

```sh
CK_EMIT_GRANT_REVOKE_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --test revoke_bus_api durable_grant_revoke_producer_samples_are_pinned
```

Without the environment variable, the same test compares both files byte for byte.
