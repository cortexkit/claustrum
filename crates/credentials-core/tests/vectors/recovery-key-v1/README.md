# Recovery key v1 vectors

`vectors.json` contains one deterministic case using **public test inputs**.
Do not install these keys or reuse these salts and nonces. Hex fields are
lowercase with no prefix. `password_utf8_hex` encodes the exact UTF-8 bytes,
including the leading and trailing spaces.

- `words` is the 256-bit recovery key's BIP39 English entropy encoding, not a
  BIP39 seed. The three HKDF-SHA256 derivations use the raw 32 bytes and no salt.
- `wrap_key_hex` uses `claustrum/master-key-wrap/v1`. `engram_key_hex` uses
  `engram/recovery-copy/v1`; `key_b64url` is the same 32 bytes encoded as unpadded
  RFC 4648 §5 base64url. `recovery_key_id` uses `claustrum/recovery-key-id/v1`
  with a 16-byte output.
- `wrap_file_hex` is the entire 100-byte file. Its XChaCha20-Poly1305 associated
  data is the 20-byte `ck-recovery-wrap/v1\n` tag (with LF), followed by the
  raw eight-byte `master_key_id`. The nonce and the sealed master key follow.
- `export_file_hex` is the entire 123-byte file. Its XChaCha20-Poly1305 associated
  data is the 22-byte `ck-recovery-export/v1\n` tag (with LF), followed by the
  13-byte Argon2id profile and 16-byte salt. The profile is memory (65536 KiB),
  passes (3), lanes (1), each `u32` big-endian, and version `0x13` as one byte.
  The KDF output is 32 bytes. The nonce and the sealed recovery key follow.

From the repository root, regenerate `vectors.json` and `SHA256SUMS` with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-core \
  --features test-support --lib recovery_key_v1_vectors_are_generated_and_pinned
```

Normal test runs recompute the vector and byte-compare it and the checksums.
