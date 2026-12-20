# Fleet flow approval grant replies, v1.1

This replaces the recording in [flow-approval-grant-replies-v1.json](../flow-approval-grant-replies-v1.json)
without changing it. The vault's member remains `fed-computer:deadbeef100000000000000000000000`;
its grant bindings and records use machine id `deadbeef200000000000000000000000`.
`saved-key-plus-connection` records the current fleet connection statement (v2).

The `one-key`, `two-keys`, and `saved-key-plus-connection` cases show accepted replies;
`binding-mismatch` is a negative example with methods that disagree with the signed row.

Regenerate `cases.json` and `SHA256SUMS` with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum recorded_fleet_flow_approval_replies_match_the_fixture
```

Without the environment variable, the test compares both files byte for byte.
