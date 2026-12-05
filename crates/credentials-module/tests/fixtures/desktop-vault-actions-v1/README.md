# Desktop vault action samples

`desktop-vault-actions.json` records the vault's `operator.op` and login session
handlers. Each reply records its frame kind and body; `StreamEnd` with a `null`
body represents an empty wire body. The unstamped `operator.op`, `login.start`,
`login.complete`, `login.cancel`, and `login.watch` requests record the
`operator_carrier_required` route Error.

`desktop-key-create.json` records `gateway.create` and `apikey.create` successes
and refusals, including the inventory with private named keys. Success receipts
use a fixed sample incarnation after checking the actual stored incarnation.
`SHA256SUMS` pins both JSON files.

Regenerate through the handlers:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum desktop_vault_actions_samples_are_producer_generated_and_pinned
```

The `desktop-vault-actions-samples-v1` tag retains the original recording.
