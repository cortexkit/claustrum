# Exact credential release samples

These samples record Basal's flow-run `secret.use` with the `credential` selector.
The vault advertises this selector with the `secret-use-credential/v1` capability.

- `api-key.json` records an API key release while the provider has two entries,
  a `not_found` refusal for an id pinned only by another flow, and a
  `credential_replaced` refusal after replacing the approved key.
- `grammar.json` records the permanent `invalid_request` Result for a request
  with no selector and for a request with two selectors.
- `token-key.json` records an App Store Connect token key release. The test
  verifies the JWT signature and the raw query in its scope before recording
  the scope and replacing the token with a placeholder.

The tests drive the real request handlers and compare the normalized samples
byte for byte. Released keys and tokens are replaced with placeholders; the
samples are not credentials to replay.

From the repository root, regenerate the samples and checksums with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum -- secret_use_credential_samples
(cd crates/credentials-module/tests/fixtures/secret-use-credential-v1 && LC_ALL=C shasum -a 256 README.md *.json > SHA256SUMS)
```
