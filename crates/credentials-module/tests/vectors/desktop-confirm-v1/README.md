# desktop-confirm-v1

Samples for desktop-confirmed answers: `secret.approve`, `secret.delete` and
`access.approve` on a direct route the daemon stamped `alfonso-desktop`,
answered by the daemon's `operator.confirm` stand-in. The contract is
`docs/wire-contract-v1.md`, "Desktop-confirmed answers".

| File | What it is |
|---|---|
| `access.confirmed.json` | An added-access grant the person confirmed. |
| `allow.confirmed.json` | A secret-use grant the person confirmed. |
| `allow.declined.json` | The person declined; nothing is written. |
| `allow.not-home.json` | Refused before any prompt: this vault is not the secrets home. |
| `allow.switch-off.json` | Refused without prompting: the confirm switch is off. |
| `allow.unavailable.json` | No presence at the daemon; the request stays answerable. |
| `allow.unstamped.json` | `operator_carrier_required` route Error: no desktop stamp, no prompt. |
| `delete.confirmed.json` | A secret delete the person confirmed. |
| `SHA256SUMS` | SHA-256 of the eight JSON files. |

All nine are written by the `desktop_confirm_*` tests in
`crates/credentials-module/src/desktop_confirm_tests.rs` (included into
`secret_home_vectors_tests.rs`), which fail when a file differs from what the
handlers produce. Never edit them by hand; regenerate with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum desktop_confirm
```

Each sample uses the `secret-home-desktop-v1` shape with one extra field,
`summary`: the single-line prompt the vault sent the person, `null` when the
vault sent no prompt (the `not-home`, `switch-off` and `unstamped` refusals).

- The clock is fixed at 1700000000000 (2023-11-14T22:13:20Z) so the bytes
  repeat. Request ids are fixed per sample (`01HF7YAT00…`), and the device
  fingerprint is the vault's own self member (`fed-computer:0000…0011`).
