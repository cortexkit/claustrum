# Samples from Approvals (Cingulate)

Each folder is a byte-for-byte copy of a sample set in
[Cingulate](https://github.com/cortexkit/cingulate). Its `SHA256SUMS` pins every file,
including the set's own `README.md`, so don't edit anything inside a folder.

| Folder | Origin | SHA-256 of `SHA256SUMS` |
|---|---|---|
| `grant-card-v2.3` | `test-vectors/grant-card-v2.3`, tag `grant-card-v2.3` | `7b29b86b68c436e4c6a830be305535f336c64e710249752406c6ca571b8fcf39` |
| `grant-card-batch-v2` | `test-vectors/grant-card-batch-v2`, **pretag**: copied before the set was tagged | `3b79ac14d50abbff47527848e2be16c8d99fc6a323e4ed02e0d306387b3304b8` |
| `flow-install-grants-v2` | `test-vectors/flow-install-grants-v2`, **pretag**: copied before the set was tagged | `9e5c4a880d853a24b33cf40acb5b6e31347daf556df76ec54470680059ce3fad` |

A pretag set can still change until it is tagged. When it is, compare the tag's
`SHA256SUMS` with the hash here and write the tag into the table.

`grant-card-batch-v2` and `flow-install-grants-v2` show a card that a device answered
with one signature for all its permissions. The vault delivers their record containers in
`crates/credentials-core/src/fleet_record_guard/approvals_list_replay_tests.rs` and
answers their `secret.approve` calls in
`crates/credentials-module/tests/support/approvals_list_replay.rs`.
`served-revoke-this-computer.json` is a single recorded reply, not a sample set.
