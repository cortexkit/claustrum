# The Permissions row for starting test runs: producer samples v1

`cases.json` records what Approvals sees of a bot that got Read, Change and Send on one card
and the two groups of GitHub vocabulary v1.5 on a second one. The replies come from the
vault's `reserved:cingulate` provider route, and the confirmations from the store code that
answers removal events. All names are synthetic. The contract is in the
[wire contract](../../../../../docs/wire-contract-v1.md#the-row-for-starting-test-runs).

Each removal starts from a new vault with the list of `list-before`, except
`remove-start-row-again`, which follows `remove-start-row`.

| Case | What it shows |
|---|---|
| `list-before` | The main row, whose `fleet` names the newer grant, and the row for starting: its own id and time, and no `fleet`. |
| `remove-start-row`, `list-after-removing-the-start-row` | Only starting is gone. The main row is unchanged. |
| `remove-start-row-again` | `not_found`. |
| `remove-main-row`, `list-after-removing-the-main-row` | Both rows are gone. |
| `event-start-row`, `list-after-event-start-row` | The same removal as an event, because the vault was off. |
| `event-main-row`, `list-after-event-main-row` | The main row as an event for this computer: both grants end. |
| `event-main-row-on-all-computers` and its list | The event names only the newer grant. One signed removal ends both, and `fleet_revoke` names it. |
| `event-names-a-grant-that-is-gone` and its list | The named grant is gone, but earlier grants of the same row live. They end with one signed removal, and the answer is as always. |
| `event-asked-before-the-second-approval` and its list | The person asked for the removal between the two approvals: the second grant stays. |

`signed_removals` holds the records that the vault hands to Connected Devices for signing
after the call. It is not part of the reply. Grant ids, record ids and digests are random or
depend on random ids; here they are counters, and the same number is the same thing. The
times of applying a removal are fixed ones.

Regenerate `cases.json` and `SHA256SUMS` with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module \
  --features credentials-core/test-support --bin ck-claustrum permissions_start_row_samples_are_pinned
```

Without `CK_EMIT_SECRET_VECTORS`, the same test compares both files byte for byte.
