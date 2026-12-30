# Connected Devices samples

| Folder | Supplied sample | SHA-256 of `SHA256SUMS` |
|---|---|---|
| `paired-devices-v11` | Direct phone pairing, `cases.json` digest prefix `5e0c5d94` | `3be9eca415d5bbd6f98c3443513dab26fae188d3998f93bc722946c17d7fd1d1` |

The v11 folder copies the supplied Connected Devices `paired-devices-v11`
sample set byte for byte, including its README and manifest.
Neither of its phone rows qualifies for recovery transfer: one has direct
pairing but no accepted attestation, and the other has attestation without
direct pairing. The reduced paired-device list returned to ck-bus contains
only membership facts, not evidence that a phone can approve a transfer.

The unchanged `paired-devices-v9` `empty` case independently pins the vault's
computer ID derivation from its own Noise static public key.
