# Connect flow v1.5 own-client mark sample

`connect-describe.json` records the same trusted desktop and paired phone
`connect.describe` cases as `connect-flow-v1.4`, now carrying the `client`
member. Google Workspace and Slack entries have `"client": "own"`: a first
sign-in to a new id needs the person's own OAuth app client ID and secret, and
signing in again on an existing id omits them and reuses the saved client. The
member is absent for every other provider. The vault contains one active
synthetic Google Workspace login and no Slack login.

`connect-flow-v1.4` stays as published, without the `client` member.

From the repository root, regenerate the sample and checksums with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum -- connect_describe_own_client_sample_on_both_routes
(cd crates/credentials-module/tests/fixtures/connect-flow-v1.5 && LC_ALL=C shasum -a 256 README.md *.json > SHA256SUMS)
```
