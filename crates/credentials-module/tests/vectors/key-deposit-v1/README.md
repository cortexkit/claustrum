# key-deposit-v1

Known-answer vectors for the [phone `key.deposit` operation](../../../../../docs/wire-contract-v1.md#keydeposit).
All keys and identifiers are invented and public. Never install these keys in
a live vault or send these requests to one.

- `openai.json` deposits a single key with label `work` and a `connect_ref`
  shared by two approved flows. The phone can seal the key as pasted, including
  leading and trailing whitespace; the vault trims it before storing the key.
- `appstoreconnect.json` deposits `issuer_id`, `key_id`, and `private_key`
  (a P-256 PKCS#8 PEM with LF line endings), without `label` or `connect_ref`.

The phone is the HPKE Auth sender and the vault is the recipient. The suite
uses DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, and ChaCha20Poly1305. The
`hpke.phone` and `hpke.vault` keys are raw 32-byte X25519 keys in hex, not DER.
Pass the decoded `hpke.ikm_e_hex` to the KEM's RFC 9180 `DeriveKeyPair` for the
ephemeral key; it is input key material, not the ephemeral private key. Each
seal starts at sequence zero in a fresh context.

`hpke.info`, `aad`, and `plaintext` each give the same bytes as `hex` and as
a JSON string `utf8`. Decode the string and use its UTF-8 bytes as-is; don't
parse and reserialize its contents. Compare the encapsulation and ciphertext
with `request.params.enc_b64url` and `request.params.ciphertext_b64url` (no
padding). `request` is the full JSON Request body. `reply` records the real
phone handler's Response; only the random `incarnation` is replaced by
`<incarnation>` (32 lowercase hex characters on the wire).

The test uses a fresh temporary vault, seals and opens through the vault's
HPKE code, and sends the generated request through the phone handler, which
rebuilds the associated data independently of the sender. `SHA256SUMS` pins
both JSON files byte for byte.

Regenerate on Linux from the repository root:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum key_deposit_v1_known_answer_vectors
```
