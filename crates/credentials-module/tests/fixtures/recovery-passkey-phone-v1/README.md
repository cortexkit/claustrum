# Phone passkey recovery wire samples, v1

See [wire contract § 19d](../../../../../docs/wire-contract-v1.md#19d-phone-passkey-recovery-files-recoverypasskey_seal_phone).
These are test-only values. Never import these keys, reuse this entropy, or use
this recovery file for a real vault.

`phone_passkey_samples_match_the_live_handlers` runs the signed admin request
and phone seal against the daemon's handlers with a fixed broker-action clock.
It captures the real card request with the Cingulate stand-in and checks that
the live seal opens to the chosen recovery key, writes one audit row, and
replays the same bytes. It then replaces the run-specific values as follows:

| Sample | Substitutions or normalization |
|---|---|
| `statement.json` | Replace the request id, PRF input and ML-KEM public key; encode with the statement codec. The statement is the decoded canonical bytes. |
| `card.filing.json` | Replace `statement_b64url` with the revised statement. |
| `card.filed.json` | Replace the stand-in's elicitation id with a fixed value. |
| `envelope.json` | Replace the request id and recompute `statement_sha256` and `payload_sha256`. The envelope is the decoded canonical bytes. |
| `seal.request.json` | Replace the envelope, DER signature, ciphertext and sealed PRF. The credential id is the same one used in the live run, desktop file and transport vector. The phone signs with the P-256 test scalar `[0x07; 32]`. |
| `seal.success.json` | Replace `file_b64url` with the fixed file from the [desktop file vector](../../../../credentials-core/tests/vectors/recovery-passkey-v1/vectors.json). The file uses the same PRF output and recovery key as the live run, with the recorded PRF input. |
| `seal.audit.json` | Project the real export row's six event fields, including actor `fed-phone:<device fingerprint>` and the recovery key id in `payload_hash`. The live audit chain is verified; the row's sequence, timestamp and chain MACs are not sampled. |
| `seal.<code>.json` | No substitutions. These are the captured refusal bodies, not the frame headers. `invalid_params` is a route `Error`; the rest are `Response` bodies. `remote_setup_incomplete` is sampled with and without a `remedy_member`. |
| `transport-vector.json` | Fixed cryptographic inputs and derived values for the same statement and seal request. |

All vector values are lowercase hex. `seed_hex` is the 64-byte ML-KEM-768
seed in FIPS 203 order (`d` followed by `z`); `m_hex` is the 32-byte randomness
for encapsulation. `expanded_decapsulation_key_hex` is the expanded key for
the same seed. `hkdf_salt_hex` is the raw statement SHA-256, and `aad_hex` is
that hash followed by the raw credential id. `nonce_hex` precedes
`sealed_prf_hex` (ciphertext and tag) in `sealed_prf_b64url` on the wire.

The standalone `recorded_phone_exchange_opens_as_one_chain` test checks
`SHA256SUMS` for every JSON sample. It derives both ML-KEM keys from the seed
and reproduces the ciphertext and shared secret from `m` using RustCrypto.
It then verifies the recorded signature and hashes, uses AWS-LC to decapsulate
the recorded ciphertext with the recorded expanded key, derives the transport
key from the recorded statement, and opens both the sealed PRF and the
recovery file. Rewriting checksums alone cannot make inconsistent samples pass.

To regenerate and then check the recorded bytes, run from the workspace root:

```sh
CK_EMIT_RECOVERY_PASSKEY_PHONE_FIXTURES=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum phone_passkey_samples_match_the_live_handlers
cargo test --locked -p credentials-module --features test-support --test recovery_passkey_phone_wire
```
