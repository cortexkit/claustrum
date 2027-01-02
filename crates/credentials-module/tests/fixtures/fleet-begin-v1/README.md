# `fleet.begin` v1 samples

`cases.json` records how a vault begins a new fleet when its computer gets the data of a lost
one back, and how undoing the restore goes back to the former fleet. Each case has the module
that calls, the method, its parameters and the response of the real fleet handlers on one encrypted test vault.
The contract is in `docs/wire-contract-v1.md`, "Fleet epoch operations".

The cases run in order. Between them, the vault mints and commits a key before
`begin_while_unnamed` and after `begin_again`; both times it is epoch 1. A prepared key stands
during `begin_while_pending`, and another one during `undo_before_naming`, which deletes it.
These calls are left out because their `mint_id` is random.

Check or regenerate:

```sh
cargo test --locked -p credentials-module --features credentials-core/test-support \
  --test fleet_epoch_vectors fleet_begin_samples_are_producer_generated_and_pinned
```

With `CK_EMIT_FLEET_BEGIN_VECTORS=1` the command writes `cases.json` and `SHA256SUMS` anew.
