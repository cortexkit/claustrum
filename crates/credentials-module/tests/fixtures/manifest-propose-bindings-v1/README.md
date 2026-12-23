# One permission card per GitHub bot: producer samples v1

`samples.json` holds calls of `manifest.propose_bindings` and the vault's real replies,
recorded through the module's own request handler. Service Connections builds its reader
from them. Stand-ins supply the bot's identity, GitHub's listing and Approvals; all names
are synthetic. The contract is in the
[wire contract](../../../../../docs/wire-contract-v1.md#one-card-for-each-bot).

Each entry has:

- `case`: its name.
- `caller` and `request`: who called, and the exact `method` and `params`.
- `frame` and `body`: the kind of the reply frame and its body. Only malformed parameters
  give an `Error` frame. Every other refusal is a `Response` with `result.error`.
- `open_cards_after`: the cards that Approvals still shows after the call, with their
  repositories. It is not part of the reply.

`proposal_id` and `grant_id` are random. Here they are counters: the same number is the
same card.

## Cases

The first eight entries are one bot's calls in order.

| Case | What it shows |
|---|---|
| `empty-list-without-a-card` | Nothing to ask and no card: `none`, without the three ids. |
| `several-pending` | One card for two repositories. Names come back as requested; the card uses lower case. |
| `same-list-again-keeps-the-card` | The same ids, and still one card. |
| `changed-list-replaces-the-card` | A third repository: new ids, and the old card is gone. |
| `answered-card-waits-for-its-record` | The person has approved, and the signed record is still on its way. The reply names the answered card. `pending` for the new repository means that a later look asks about it. |
| `answered-card-and-an-empty-list` | An empty list doesn't take back an answered card. |
| `record-arrived-and-the-rest-is-asked` | The approved repositories are `already_bound`, and a new card asks for the rest. |
| `empty-list-takes-the-card-back` | The open card is withdrawn. |
| `every-repository-status` | `pending`, `already_bound`, `declined`, and `refused` with four codes: `not_installed`, `archived`, `bound_to_other_agent`, `repository_pending_other_agent`. The other open card belongs to another Fonso's bot. |
| `nothing-left-to-ask` | The same list without the pending repository: `none`, and the card is withdrawn. |
| `approvals-has-not-taken-the-card` | `card_id` is `null` until the vault knows the card's id. |
| `repository-that-cards-cannot-name` | `refused` with `repository_unsupported`. The other repositories are on the card. No GitHub account has a dot in its name; the real cases are accounts with an underscore, and later versions may accept those. |
| `refused-*` | Refusals of the whole call. An open card stays as it is. |

## Verify or regenerate

```sh
cargo test --locked -p credentials-module --features credentials-core/test-support \
  --bin ck-claustrum manifest_propose_bindings_pins_producer_samples
```

Set `CK_EMIT_SECRET_VECTORS=1` for the same command to write `samples.json` and
`SHA256SUMS` again.
