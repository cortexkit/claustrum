# Phone passkey recovery wire samples, v3: local desktop

See [wire contract § 19d](../../../../../docs/wire-contract-v1.md#19d-phone-passkey-recovery-files-recoverypasskey_seal_phone).
These are test-only values. Never import these keys, reuse this entropy, or use
this recovery file for a real vault.

This set adds the trusted local desktop cases to the immutable
[v2 samples](../recovery-passkey-phone-v2/). Use the v2 card, statement and
ML-KEM transport vector with the v3 envelope and request. The local envelope's
`device_fingerprint` is the full lowercase SHA-256 of the desktop approval
public key's SEC1 bytes. The sample desktop signs with the P-256 test scalar
`[0x08; 32]`; the wrong-signature case uses the test phone's key instead,
without changing the local fingerprint.

The recorder files the card through the real admin handler, registers the key
with `fleet.desktop_key_register` against a scripted Connected Devices reply,
and calls the real seal handler over the stamped local route. It checks that
the sealed file opens to the chosen recovery key, replay returns identical
bytes, and the audit chain records one export by `operator_app:alfonso-desktop`.

| Sample | Substitutions or normalization |
|---|---|
| `envelope.json`, `seal.request.json` | Use v2's normalized transport, replace the fingerprint, and re-sign the canonical envelope with the test desktop key. |
| `seal.success.json` | Keep the actual seal reply, including its fresh file nonce. Later runs compare reply metadata, the header, and the opened recovery key rather than ciphertext. |
| `seal.audit.json` | Project the real export row's six event fields, without its sequence, timestamp or chain MACs. |
| `seal.phone_not_registered.json`, `seal.approval_invalid.json` | Keep the actual `Response` bodies for a missing desktop key and a signature from a different key. |

`recorded_local_desktop_exchange_opens_as_one_chain` checks `SHA256SUMS`,
reproduces the cryptographic transport using the v2 vector, verifies the
desktop signature, and opens the returned recovery file. To re-record the
samples (with a fresh success file nonce) and check them from the workspace
root:

```sh
CK_EMIT_RECOVERY_PASSKEY_LOCAL_DESKTOP_FIXTURES=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum recovery_passkey_local_desktop_samples_match_the_live_handlers
cargo test --locked -p credentials-module --features test-support --test recovery_passkey_phone_wire
```
