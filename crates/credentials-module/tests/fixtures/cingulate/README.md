# Samples from Approvals (Cingulate)

Each folder is a byte-for-byte copy of a sample set in
[Cingulate](https://github.com/cortexkit/cingulate). Its `SHA256SUMS` pins every file,
including the set's own `README.md`, so don't edit anything inside a folder.

| Folder | Origin | SHA-256 of `SHA256SUMS` |
|---|---|---|
| `grant-card-v2.3` | `test-vectors/grant-card-v2.3`, tag `grant-card-v2.3` | `7b29b86b68c436e4c6a830be305535f336c64e710249752406c6ca571b8fcf39` |
| `grant-card-batch-v2` | `test-vectors/grant-card-batch-v2`, tag `grant-card-batch-v2` | `3accae6b2dc099a356a1849cac961c966ad13c1770d12db1107a66fc849a1bca` |
| `flow-install-grants-v2` | `test-vectors/flow-install-grants-v2`, tag `flow-install-grants-v2` | `00e8985baacc6228eeef1ecdf1151d8c3fba11374117771186aaa523f4700030` |

`grant-card-batch-v2` and `flow-install-grants-v2` show a card that a device answered
with one signature for all its permissions. The vault delivers their record containers in
`crates/credentials-core/src/fleet_record_guard/approvals_list_replay_tests.rs` and
answers their `secret.approve` calls in
`crates/credentials-module/tests/support/approvals_list_replay.rs`.
`served-revoke-this-computer.json` is a single recorded reply, not a sample set.
