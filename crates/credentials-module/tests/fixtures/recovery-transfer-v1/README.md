# Recovery transfer v1: vault peer messages

These examples were written for the vault-to-vault contract, not recorded from
a live transfer. All endpoint names and identities are synthetic. Hybrid key,
encapsulation, ciphertext and signature fields use inert bytes of the required
widths. No recovery material or private key is in this set.

- `peer-wire.json` has the decoded and encoded start, cancel and ack, the offer
  and poll queries, all reply and refusal forms, and malformed wire examples.
  The SHA-256 values pin the start body, the purpose-separated signing inputs,
  and the seal context and signature input. An inert signature decodes but
  cannot verify. The Rust tests separately sign and verify with isolated keys.
- `clocks.json` has span and skew boundaries, the resend cutoff, seal windows,
  and the giver's card times with receiver skew of +119 and −119 seconds. With
  the receiver ahead, a 60-second statement can end before the signed issue
  time. With the receiver behind, the valid card is shortened to the signed end.

The approval statements and verified device signatures are independently
supplied under `../cingulate/vault-recovery-transfer-statements-v1/`.

`approver-sign.json`, pinned by `approver-sign.sha256`, records `approver.sign`
on the local desktop route. An isolated vault holds the synthetic signing key;
the pending transfer and the requester replies are supplied by test fixtures.
The recorded vault reply is not evidence that a recovery key was transferred.
Regenerate these two files by running
`recovery_transfer_approver_sign_pins_producer_samples` with
`CK_EMIT_SECRET_VECTORS=1`.

`cli-results.jsonl` has written samples of the command's JSON stdout and exit
codes for Setup. The CLI tests check them against scripted local admin replies;
these samples do not record a real transfer or a real user's computers.

`cli-status.jsonl` samples the optional `recovery_transfer` and
`recovery_transfer_supported` members of
`ck auth status --json` after those outcomes. In `setup_skip`, Setup did not
call import and there is no attempt to report. A lost start reply has no
request ID in the command output, but a later status can show the filed
request. These are written samples, not observations of Setup or two vaults.

## Desktop replies

`desktop-replies.json` records `recovery.transfer_status`,
`recovery.transfer_start` and `recovery.transfer_cancel` on the local Desktop
route. Each case contains the request and the entire JSON response body,
including the outer `result`. Test stand-ins supply peer, roster and approval
evidence. The restart cases reopen a vault with saved progress. All cases are
recorded; none of the Desktop replies are built from types. Names and IDs are
synthetic, and the recorder fixes the visible clocks and IDs.

From the repository root, regenerate `desktop-replies.json` and `SHA256SUMS` with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --lib \
  recovery_transfer_desktop_replies_are_recorded_and_pinned
```

Ordinary test runs compare the recorded JSON and the checksums byte for byte.
`SHA256SUMS` covers every other file in this directory, including this README.
