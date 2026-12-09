# Phone passkey recovery wire samples, v2

See [wire contract § 19d](../../../../../docs/wire-contract-v1.md#19d-phone-passkey-recovery-files-recoverypasskey_seal_phone).
These are test-only values. Never import these keys, reuse this entropy, or use
this recovery file for a real vault.

`phone_passkey_samples_match_the_live_handlers` runs the signed admin request
and phone seal against the daemon's handlers with a fixed broker-action clock,
request id, and raw PRF input. It captures the real card request with the Cingulate
stand-in and checks that the live seal has the evaluated PRF input in its header,
opens to the chosen recovery key, writes one audit row, and replays the same bytes.
The recorder handles run-specific values as follows:

| Sample | Substitutions or normalization |
|---|---|
| `statement.json` | Replace the ML-KEM public key and encode with the statement codec. The statement is the decoded canonical bytes. |
| `card.filing.json` | Replace `statement_b64url` with the revised statement. |
| `card.filed.json` | Replace the stand-in's elicitation id with a fixed value. |
| `envelope.json` | Recompute `statement_sha256` and `payload_sha256` for the normalized transport. The envelope is the decoded canonical bytes. |
| `seal.request.json` | Replace the envelope, DER signature, ciphertext and sealed PRF. The credential id is the same one used in the live run, desktop file and transport vector. The phone signs with the P-256 test scalar `[0x07; 32]`. |
| `seal.success.json` | Keep the actual phone seal reply. The file's nonce and ciphertext come from one live run because the vault generates a fresh nonce for every seal. Later runs compare reply metadata, the header, and the opened recovery key rather than expecting identical ciphertext. |
| `seal.audit.json` | Project the real export row's six event fields, including actor `fed-phone:<device fingerprint>` and the recovery key id in `payload_hash`. The live audit chain is verified; the row's sequence, timestamp and chain MACs are not sampled. |
| `seal.<code>.json` | No substitutions. These are the captured refusal bodies, not the frame headers. `invalid_params` is a route `Error`; the rest are `Response` bodies. `remote_setup_incomplete` is sampled with and without a `remedy_member`. |
| `transport-vector.json` | Fixed cryptographic inputs and derived values for the same statement and seal request. |

All vector values are lowercase hex. `seed_hex` is the 64-byte ML-KEM-768
seed in FIPS 203 order (`d` followed by `z`); `m_hex` is the 32-byte randomness
for encapsulation. `expanded_decapsulation_key_hex` is the expanded key for
the same seed. `hkdf_salt_hex` is the raw statement SHA-256, and `aad_hex` is
that hash followed by the raw credential id. `nonce_hex` precedes
`sealed_prf_hex` (ciphertext and tag) in `sealed_prf_b64url` on the wire.
`evaluated_prf_input_hex` is the computer-bound input derived from the recorded
statement. `prf_output_hex` is a test stand-in for the authenticator output on
that evaluated input.

The standalone `recorded_phone_exchange_opens_as_one_chain` test checks
`SHA256SUMS` for every JSON sample. It derives both ML-KEM keys from the seed
and reproduces the ciphertext and shared secret from `m` using RustCrypto.
It then verifies the recorded signature and hashes, uses AWS-LC to decapsulate
the recorded ciphertext with the recorded expanded key, derives the transport
key from the recorded statement, and opens the sealed PRF. It independently
derives the evaluated input from the statement, checks it against the transport
vector and file header, and opens the recovery file with the recorded PRF
output. Rewriting checksums alone cannot make inconsistent samples pass.

To re-record (with a fresh success file nonce) and check the samples, run from
the workspace root:

```sh
CK_EMIT_RECOVERY_PASSKEY_PHONE_FIXTURES=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum phone_passkey_samples_match_the_live_handlers
cargo test --locked -p credentials-module --features test-support --test recovery_passkey_phone_wire
```
