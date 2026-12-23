# Sign-in warning sample

`login-providers.json` records full `login.providers` replies on the trusted desktop and
paired phone routes. `oauth:anthropic` and `antigravity:google` have the `warning` member:
the text to show before a new sign-in, a link to the provider's own rules, and in `instead`
the id of the API-key entry of the same list. No other entry has the member. Many
entries with `"mode": "key"` have `key_url`, the provider's page where a person makes the
key. It is absent when the vault knows only documentation or an unrecognisable host.

From the repository root, regenerate the sample and checksums with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum -- login_providers_warning_sample_on_both_routes
(cd crates/credentials-module/tests/fixtures/login-warning-v1 && LC_ALL=C shasum -a 256 README.md *.json > SHA256SUMS)
```
