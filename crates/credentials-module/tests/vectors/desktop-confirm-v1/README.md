# desktop-confirm-v1

Samples for desktop-confirmed answers: `secret.approve`, `secret.delete`,
`access.approve` and `manifest.approve` on a direct route the daemon stamped `alfonso-desktop`,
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
| `flow-allow.confirmed.json` | A flow-install secret grant the person confirmed. |
| `manifest.card-ref.json` | A manifest binding refused before prompting because the request included `card_ref`. |
| `manifest.confirmed.json` | A manifest binding the person confirmed. |
| `manifest.declined.json` | A manifest binding the person declined; nothing is written. |
| `SHA256SUMS` | SHA-256 of the twelve JSON files. |

The JSON files and `SHA256SUMS` are written by the `desktop_confirm_*` tests in
`crates/credentials-module/src/desktop_confirm_tests.rs` (included into
`secret_home_vectors_tests.rs`), which fail when a file differs from what the
handlers produce. Never edit them by hand; regenerate with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum desktop_confirm
```

Each sample uses the `secret-home-desktop-v1` shape with one extra field,
`summary`: the single-line prompt the vault sent the person, `null` when the
vault sent no prompt (the `not-home`, `switch-off`, `unstamped` and `card-ref` refusals).

| Sample | Desktop method and exact parameter members | Vault reply |
|---|---|---|
| `flow-allow.confirmed.json` | `secret.approve` with `envelope_b64url` (a secret-use allow envelope with `duration: "version"` for `daily-import`) and `card_ref: "flow-card"`. | Response with one `result.results` entry containing the request ID and `outcome: "granted"`. |
| `manifest.card-ref.json` | `manifest.approve` with `envelope_b64url` (the same manifest-binding allow envelope as the confirmed sample) and `card_ref: "manifest-card"`. | Error frame with `code: "invalid_params"` and `message: "params not decodable: invalid secret params"`. |
| `manifest.confirmed.json` | `manifest.approve` with only `envelope_b64url` (a manifest-binding allow envelope for adding `Octo/New` to `repo-bot`). | Response with `result` containing `status: "approved"`, `version: 29`, `proposal_id` and `manifest_sha256`. |
| `manifest.declined.json` | `manifest.approve` with only `envelope_b64url` (the same envelope as the confirmed sample). | Response with `result.error` containing `code: "approval_declined"`, `class: "permanent"` and `reason: "person"`. |

The JSON samples give the literal `envelope_b64url` values. None of these
requests includes a signature. The flow sample uses a home-local
`ck-secret-flow-statement/v1` statement. A v2 or v3 flow statement uses the
same call unchanged: the envelope carries the statement's digest, not its bytes.

- The clock is fixed at 1700000000000 (2023-11-14T22:13:20Z) so the bytes
  repeat. Request and proposal IDs are pinned (`01HF7YAT00…`), and the device
  fingerprint is the vault's own self member (`fed-computer:0000…0011`).
