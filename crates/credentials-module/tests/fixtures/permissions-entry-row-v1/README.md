# Connection entry permissions samples

`cases.json` records the request and response JSON bodies on the vault's `reserved:cingulate` provider route. The cases run on one fleet vault, in this order:

1. `list-with-entry-row`: unfiltered `permissions.list` returns an ordinary agent-secret permission followed by the flow connection entry permission.
2. `revoke-entry-row`: `permissions.revoke` uses the listed entry ID and returns `revoked`; `vault_after` counts the rows left in `flow_entry_grants`.
3. `list-after-revoke`: the same unfiltered list returns only the unchanged agent-secret permission.
4. `revoke-again`: revoking the same entry ID returns `not_found`.

`permissions_entry_row_samples_are_pinned` uses `grant_connection` to file and approve a v2 connection with the reused `connect-flow-v2` phone rig and fixed approval clock. `seed_ordinary_grant` adds a synthetic permanent permission; neither row expires against the handler's wall clock. `permissions_case` records replies from the real route dispatcher and checks that compact JSON encoding reproduces the served reply bytes.

Regenerate `cases.json` and `SHA256SUMS` with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum permissions_entry_row_samples_are_pinned
```

Without `CK_EMIT_SECRET_VECTORS`, the same test compares both files byte for byte.
