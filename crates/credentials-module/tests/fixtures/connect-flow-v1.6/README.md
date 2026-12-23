# Connect flow v1.6 key page sample

`connect-describe.json` records `connect.describe` on the trusted desktop and paired phone
routes for a GitHub key, an OpenAI key, a key made of several fields and a browser sign-in.
The two single-field keys carry `key_url`: the provider's `https` page where a person makes
the key. GitHub's opens the token form with the needed read permissions filled in. The
member is absent for the other two; without it, show the page as before.

Earlier `connect-flow` sets stay as published, without `key_url`.

From the repository root, regenerate the sample and checksums with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum -- connect_describe_key_url_sample_on_both_routes
(cd crates/credentials-module/tests/fixtures/connect-flow-v1.6 && LC_ALL=C shasum -a 256 README.md *.json > SHA256SUMS)
```
