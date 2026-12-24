# Phone passkey recovery wire samples: Android v1

See [wire contract § 19d](../../../../../docs/wire-contract-v1.md#19d-phone-passkey-recovery-files-recoverypasskey_seal_phone).
These are test-only values. Never import these keys, reuse this entropy, or use
this recovery file for a real vault.

This set adds a paired Android phone to the
[v2 samples](../recovery-passkey-phone-v2/). Its row in Connected Devices says
`attested_by: "android_key"`, so the vault takes an answer only while that row
names the approval key that the phone registered. Use the v2 card, statement and
ML-KEM transport vector with this set's envelope and request. The sample phone
signs with the P-256 test scalar `[0x09; 32]`.

The recorder registers the key under a row that proves it, files the card through
the real admin handler, and makes the answer with `seal_answer` and
`envelope_bytes` from `cortexkit-recovery-file`. It sends one valid request to the
real seal handler three times, with a different row each time. After both refusals
the card is still pending and nothing is exported. It then checks that the sealed
file opens to the chosen recovery key, that a resend returns identical bytes, and
that the audit chain records one export by `fed-phone:<device fingerprint>`.

| Sample | Substitutions or normalization |
|---|---|
| `paired-devices.json` | The scripted `callosum.paired_devices_read` reply for each of the three outcomes. |
| `envelope.json`, `seal.request.json` | Use v2's normalized statement and transport, signed by the test phone's key. The envelope bytes equal v2's, because the device fingerprint is the same. |
| `seal.success.json` | Keep the actual seal reply, including its fresh file nonce. Later runs compare reply metadata, the header, and the opened recovery key rather than ciphertext. |
| `seal.audit.json` | Project the real export row's six event fields, without its sequence, timestamp or the authentication codes of the audit chain. |
| `seal.approval_key_unproven.json` | Keep the actual `Response` body when the row names another key. |
| `seal.phone_not_registered.json` | Keep the actual `Response` body when the phone was paired again and has not registered its key under the new pairing. |

`recorded_android_exchange_opens_as_one_chain` checks `SHA256SUMS`, reproduces
the cryptographic transport using the v2 vector, verifies the phone's signature,
and opens the returned recovery file. `crates/recovery-file/tests/vectors` ships
a copy of this set, and a test compares the two. To re-record the samples (with a
fresh success file nonce) and check them from the workspace root:

```sh
CK_EMIT_RECOVERY_PASSKEY_ANDROID_FIXTURES=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum recovery_passkey_android_samples_match_the_live_handlers
cp crates/credentials-module/tests/fixtures/recovery-passkey-phone-android-v1/{*.json,README.md,SHA256SUMS} crates/recovery-file/tests/vectors/recovery-passkey-phone-android-v1/
cargo test --locked -p credentials-module --features test-support --test recovery_passkey_phone_wire
```
