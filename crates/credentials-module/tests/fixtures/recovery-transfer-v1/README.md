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
