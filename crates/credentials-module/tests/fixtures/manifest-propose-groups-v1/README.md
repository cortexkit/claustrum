# One card for new bot permissions: producer samples v1

`samples.json` holds calls of `manifest.propose_groups` and the vault's real replies,
recorded through the module's own request handler. Service Connections builds its reader
from them. Stand-ins supply GitHub's answers and Approvals; all names are synthetic. The
contract is in the
[wire contract](../../../../../docs/wire-contract-v1.md#one-card-for-new-groups).

Each entry has:

- `case`: its name.
- `caller` and `request`: who called, and the exact `method` and `params`.
- `frame` and `body`: the kind of the reply frame and its body. Only malformed parameters
  give an `Error` frame. Every other refusal is a `Response` with `result.error`.
- `open_cards_after`: the cards that Approvals still shows after the call, with the holder,
  bot, repository and groups of each row as signed. It is not part of the reply.

## Cases

| Case | What it shows |
|---|---|
| `nothing-to-ask` | No bot has a permission that lacks a group: `none`. |
| `one-card-for-three-bots` | Three bots with older permissions share one card. Each row has only the two new groups. |
| `same-call-keeps-the-open-card` | The same card. |
| `added-bot-replaces-the-card` | A second bot's App has got the GitHub permission: a new card for both, and the old one is gone. |
| `before-the-no`, `after-the-no` | The person declines the card. The same call then answers `none`. |
| `before-the-yes`, `answered-card-waits-for-its-record`, `after-the-yes` | The person approves. The reply names the answered card until its signed record arrives, and then `none`. |
| `bot-grants-active-after-the-yes` | `bot_grants.active` afterwards: one binding for the bot with its repository once, and no groups, exactly as before the yes. |
| `installation-without-actions-write` | The App's installation only reads Actions, so nothing is asked. |
| `more-than-64-rows`, `the-rest-after-the-first-64` | 74 rows are waiting: the card has 64, and after its yes the next one has ten. |
| `approvals-has-not-taken-the-card` | `card_id` is `null` until the vault knows the card's id. |
| `refused-*` | Refusals. An open card stays as it is. |

## Verify or regenerate

```sh
cargo test --locked -p credentials-module --features credentials-core/test-support \
  --bin ck-claustrum manifest_propose_groups_pins_producer_samples
```

Set `CK_EMIT_SECRET_VECTORS=1` for the same command to write `samples.json` and
`SHA256SUMS` again.
