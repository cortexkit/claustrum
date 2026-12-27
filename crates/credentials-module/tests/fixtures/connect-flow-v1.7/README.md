# Connect flow v1.7 key note sample

`connect-describe.json` records `connect.describe` on the trusted desktop and paired phone
routes for Google's single-field key, two other single-field keys, a key made of several
fields and a browser sign-in. Google's `key` row carries `note` beside `key_url`. Every
other row has no `note`.

Show `note` above the key field exactly as it is; it's absent for every provider without one.

Earlier `connect-flow` sets stay as published, without `note`.

From the repository root, regenerate the sample and checksums with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --features test-support --lib connect_describe_note_sample_on_both_routes
(cd crates/credentials-module/tests/fixtures/connect-flow-v1.7 && LC_ALL=C shasum -a 256 README.md *.json > SHA256SUMS)
```
