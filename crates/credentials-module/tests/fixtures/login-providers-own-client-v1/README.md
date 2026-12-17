# Login providers own-client sample

`login-providers.json` records full `login.providers` replies on the trusted
desktop and paired phone routes. Google Workspace and Slack entries have
`"client": "own"`: a first sign-in to a new login id needs the person's own OAuth app
client ID and secret, and signing in again on an existing id omits them and
reuses the saved client. The `client` member is absent for every other provider. The
vault contains one active synthetic Google Workspace login and no Slack login.

From the repository root, regenerate the sample and checksums with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum -- login_providers_own_client_sample_on_both_routes
(cd crates/credentials-module/tests/fixtures/login-providers-own-client-v1 && LC_ALL=C shasum -a 256 README.md *.json > SHA256SUMS)
```
