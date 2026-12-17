`billing.json` records real `operator.op` refusals for a synced name: a plan,
charge basis (v2) or allowance (v3) change without a reviewed set is refused with
`statement_outdated`; a change with a stale set is refused with `not_found`.
The test checks the same refusals on authenticated `admin.op` requests.
`SHA256SUMS` pins the recorded
bytes. To regenerate this version only:

```sh
CK_EMIT_SYNC_CHANGE_SET_FIXTURES=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum synced_billing_metadata_requires_review_on_both_admin_carriers
```
