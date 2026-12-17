`cases.json` records a synced key whose value carries an operator plan, charge
basis and monthly allowance, along with the receiver's `credential.list_scoped`
row. A later copy with the same kind and payload but different billing settings
merges without a choice. The receiver lists the earliest copy's settings.

The test takes the value from the owner's stored sync item, using an inert sample
payload. The receiving peer lists use fixed item ids and creation times; the
listing fixture pins the local incarnation and plan observation time.
`SHA256SUMS` pins the recorded bytes. To regenerate this version only:

```sh
CK_EMIT_SYNC_CONFLICT_LISTING_FIXTURES=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum synced_billing_metadata_reaches_receivers_and_the_earliest_copy_wins
```
