# A recovery-key card while an older Approvals runs

The vault's own reads of three synthetic cards (open, given, declined), recorded with the real code:

- `before.json`: Approvals 0.95.0, before the way back.
- `older.json`: 0.94.0 on the same database, after `ck upgrade --undo`.
- `again.json`: 0.95.0 again on the database that 0.94.0 has used.

Each case has the request and the reply (`result` or `error`). In `older.json` nothing is an
answer or an end: `get` gives `elicitation_not_found`, `await` gives `elicitation_not_owner`, and
`answers` has the cursor behind both answers without a record. In `again.json` the feed read from
that cursor stays empty; only `get` by id finds the yes.
