# A list that doesn't fit on one card: producer samples v1

`cases.json` holds two calls of `manifest.propose_bindings` with 66 repositories, and the
vault's real replies, recorded through the module's own request handler. A vault that
accepts lists of up to 1,000 names advertises `bot-binding-proposals-1000/v1`; without it a
65th name is `invalid_params`. The contract is in the
[wire contract](../../../../../docs/wire-contract-v1.md#one-card-for-each-bot).

The entries have the same members as those of the
[samples for short lists](../manifest-propose-bindings-v1/README.md), and all names are
synthetic. `proposal_id` and `grant_id` are counters: the same number is the same card.

| Case | What it shows |
|---|---|
| `more-than-64-names` | All 66 repositories are `pending`. The card asks for the first 64 by name; the reply doesn't say which two wait. |
| `the-rest-after-the-first-64` | The person declined that card. The same list again: 64 are `declined`, and a new card asks for the other two. |

## Verify or regenerate

```sh
cargo test --locked -p claustrum-daemon --features credentials-core/test-support \
  --lib manifest_propose_bindings_1000_pins_producer_samples
```

Set `CK_EMIT_SECRET_VECTORS=1` for the same command to write `cases.json` and
`SHA256SUMS` again.
