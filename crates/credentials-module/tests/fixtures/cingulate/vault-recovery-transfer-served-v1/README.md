# Recovery key for another computer: served card and answers

These are requests and replies from the Approvals handler with an invented vault,
phones, and computers. The statements and signatures come from the test keys in
[`vault-recovery-transfer-statements-v1`](../vault-recovery-transfer-statements-v1/README.md).
There is no recovery key in the examples. Each scenario starts with a scratch store;
`phone-wins` and `local-wins` are independent. Watch cases show streamed `item`s
rather than unary `result` replies.

- `phone-wins.json`: file on the vault route, repeat, or conflict; the opening
  notice; list, watch and get on both named routes; a later served time and the
  app-features preflight; a signed yes, the losing answer, both apps' read-backs,
  the vault's exact bytes, and exact replay after the end.
- `local-wins.json`: both computer fingerprints are shown in full when their last
  eight characters match. The local yes carries the local key fingerprint in the
  envelope; the vault gets the daemon-stamped route separately.
- `no-release.json`: every refused envelope leaves the card open. A phone's
  unsigned decline has `answeredDevice` and no digest; its allow wouldn't match
  that result when checking for a lost reply. A withdrawn or expired card also
  cannot record a late yes.
- `hidden-*.json`: pending and history reads, watch, get and answer on routes that
  aren't eligible. A simulator is refused operator access; a paired desktop,
  unlisted phone or phone without `served-time` can't find the card.

Check or regenerate from the repository root:

```sh
cargo run --locked -p cingulate-vectors --example generate_vault_recovery_transfer_served_vectors -- --check
```

Omit `-- --check` to regenerate the JSON and its checksums. See the
[phone contract](../../docs/contracts/consent-phone-v2.md#recovery-key-for-another-computer-0950)
for the checks an app must make before accepting a yes or reporting it recorded.
