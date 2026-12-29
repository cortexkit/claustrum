# Token key samples

`desktop-key.json` records App Store Connect provider and connector rows, the
`login.start` redirect to `key.create`, and `key.create` replies and refusals.
`phone-key.json` records `key.deposit` over the phone handler, including replay
and cross-operation refusal. `scoped-read.json` and `scoped-refusals.json` pin
`credential.get_scoped` for the token key, including cache expiry and scope checking.

The tests verify real request and reply material in memory. The files replace
tokens, incarnations, encapsulations and ciphertext with named placeholders; no
private field values are written. Placeholder strings in byte fields describe
the wire shape and are not requests to replay. The `key.deposit` info bytes and
associated data (with and without optional fields) have independent hex vectors
in the `credentials-core` test `key_deposit_info_aad_and_plaintext_match_independent_hex_vectors`.

The v1 `desktop-key.json` stays as recorded at the `token-key-v1` git tag. The
current desktop producer writes the [v1.1 recording](../token-key-v1.1/README.md).

From the repository root, regenerate the phone and scoped-read samples and
refresh the checksums with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --features test-support --lib -- \
  phone_key_deposit_samples_cover_preflight_envelope_fields_and_replay \
  token_key_serves_verified_jwts_and_audits_each_read_path \
  token_key_scope_grammar_precedes_admission_and_kind_follows_it
(cd crates/credentials-module/tests/fixtures/token-key-v1 && LC_ALL=C shasum -a 256 README.md *.json > SHA256SUMS)
```
