# Connect flow v1.4 own-client catalog sample

Own-client providers use the operator's own OAuth app client credentials.

`connect-describe.json` records trusted desktop and paired phone replies for
Google Workspace and Slack. The vault contains one active synthetic Google
Workspace login and no Slack login. Display names come from `login.providers`.

`login-start.json` records trusted desktop starts for each provider: first
sign-in with a synthetic client and a requested scope, then re-consent on the
same id with both client fields omitted and a wider scope set. The re-consent
cases seed a synthetic stored login; no browser or provider call is made.
Session ids, OAuth state, PKCE challenges, and loopback ports are normalized.

From the repository root, regenerate the sample and checksums with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum -- connect_describe_own_client_sample_on_both_routes
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum -- connect_flow_own_client_start_samples
(cd crates/credentials-module/tests/fixtures/connect-flow-v1.4 && LC_ALL=C shasum -a 256 README.md *.json > SHA256SUMS)
```
