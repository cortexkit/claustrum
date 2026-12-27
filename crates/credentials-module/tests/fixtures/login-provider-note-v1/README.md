# Login provider note sample

`login-providers.json` records full `login.providers` replies on the trusted desktop and
paired phone routes. `apikey:google` has `note`, the sentence to read before entering its
key; every other row has no `note`.

Show `note` above the key field exactly as it is; it's absent for every provider without one.

Earlier `login-providers` sets stay as published, without `note`.

From the repository root, regenerate the sample and checksums with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --features test-support --lib login_providers_note_sample_on_both_routes
(cd crates/credentials-module/tests/fixtures/login-provider-note-v1 && LC_ALL=C shasum -a 256 README.md *.json > SHA256SUMS)
```
