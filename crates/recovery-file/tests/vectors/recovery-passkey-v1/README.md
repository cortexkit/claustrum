# Recovery passkey v1 vectors

`vectors.json` uses **public test inputs**, including the `00` through `1f`
recovery key that the sibling `../recovery-key-v1/` vector set also uses. Do not install these keys or reuse these
nonces. Hex fields are lowercase with no prefix.

Pass the file's `prf_input` unchanged as `eval.first` in the WebAuthn PRF
extension. `results.first` is the secret 32-byte PRF output. A v1 file belongs
to a credential for the relying party `recovery.cortexkit.io`; the file does
not record the relying party.

`wrap_key_hex` is HKDF-SHA256 with no salt, the PRF output as input key
material, `claustrum/passkey-recovery/v1` as info, and 32 bytes of output.
`outputs.file_hex` is the entire file. The XChaCha20-Poly1305 associated data
is the 23-byte `ck-recovery-passkey/v1\n` tag (with LF), the big-endian `u16`
credential id length, the credential id, the PRF input, and the 16 raw bytes
of the recovery key id. The 24-byte nonce and 48-byte sealed key follow.

The named `reader_cases` record the full file bytes and expected outcome for
each case. They use `inputs.prf_output_hex` unless the case supplies its own
`prf_output_hex`. `mismatched_header_id` has a valid AEAD tag, but its header
id is not the id of the sealed recovery key.

From the repository root, regenerate `vectors.json` and `SHA256SUMS` with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-core \
  --features test-support --lib recovery_passkey_v1_vectors_are_generated_and_pinned
```

Normal test runs recompute the vectors and byte-compare them and the checksums.
