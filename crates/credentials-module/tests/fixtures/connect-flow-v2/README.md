# Connection flow v2 samples

`cases.json` records selector-form `secret.request_flow_approval` and subsequent approvals
from the vault handlers. The cases run in this order:

1. `connection-item`: the phone registers; a fleet request without client features files v2.
2. `declared-connection-only`: declaring `flow-install-grants` returns the same v2 request.
3. `mixed-flow-and-connection-batch`: the same install gets a signed saved-key grant row and a v2 connection statement.
4. `registered-key-refused`: the phone's registered key and its old route fingerprint cannot approve the fleet statement.
5. `consent-key-granted`: the same envelope signed by the consent key grants the connection.
6. `v1-superseded-after-switch`: the switch consumes a pending v1 request; its consent-key answer is refused before and after the pending row is cleaned up.
7. `home-v1-registered-key-granted`: a home vault issues and approves v1 with the registered key.
8. `home-connection-v2-refused`: a crafted v2 connection item is refused with `mode_changed` on a home vault.
9. `trusted-desktop-unsigned-granted`: the scripted local Desktop confirms and commits a v2 item without a signature.
10. `fleet-bound-credential-v2-granted`: an already-bound reference files credential v2 and the phone's consent key approves it.
11. `home-credential-v2-refused`: the same credential statement form with v2 and fleet mode is refused on a home vault.
12. `paired-desktop-consent-key-granted`: the paired Desktop carrier (`fed-app:`) grants a v2 item with its Connected Devices key.
13. `desktop-mixed-install-partial-outcome`: the unsigned connection approval stands when the saved-key record in the same install is refused for an invalid signature.

`connect_flow_v2_samples_are_pinned` runs `fleet_phone_cases`, `switch_case`,
`home_connection_cases`, `approve_desktop`, `bound_case`, `paired_desktop_case`, and
`mixed_desktop_case`. `ask_entry` fixes a filed request's id and records the real handler's
reply when asked again. `approve_phone` and `approve_desktop` read `vault_after` from SQLite.
For the home v2 refusals, the test seeds the crafted bytes under a real request id: the
wire envelope identifies the statement by hash and does not transmit the body.

Regenerate both files with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum connect_flow_v2_samples_are_pinned
```

Without `CK_EMIT_SECRET_VECTORS`, the same test compares both files byte for byte.
