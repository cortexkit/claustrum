# Desktop MCP sign-in samples, v1

`cases.json` records requests and replies from the vault's trusted-desktop
route. Each case lists the method, request `params`, and replies in wire order.
Each reply has a frame type and a `body_utf8` string: decode the JSON string to
get the daemon's UTF-8 body bytes, without reserializing the body as JSON.

| Case | What it shows |
| --- | --- |
| `start_default_id` | `login.start` with `provider: "mcp"`, a `resource`, and no `id` returns a loopback browser URL with a dynamically registered client. |
| `watch_default_id` | Sign-in completes under `oauth:mcp:mcp.example.test`, derived from the resource host. The start response itself carries a session id, not a credential id. |
| `start_explicit_id` | `login.start` with a different resource on the same host and an explicit `id` also returns a loopback browser URL. |
| `watch_explicit_id` | Sign-in completes under the requested `oauth:mcp:personal` id. |
| `start_document_client` | A replacement discovers document support and uses the CortexKit client document URL as `client_id` without registration. |
| `watch_document_client` | The document-client sign-in replaces the original credential under the same id. |
| `describe_stored_resources` | `connect.describe` reports two exact URLs on one host. The signed-in `/team/mcp` is connected; `/other/mcp` is not. The generic MCP provider row has no provider-wide `connected` flag. |
| `describe_refuse_invalid_resource` | `connect.describe` returns an `invalid_params` Error frame for a non-loopback HTTP address in `resources`. |
| `watch_connector_version` | `connectors.watch` announces the initial version without sending any rows. |
| `list_connectors_after_notice` | `connectors.list` returns the announced version. The two generic logins carry their stored addresses, the hosted Notion row carries its catalog-derived address, and the ordinary Claude login omits `resource`. |
| `refuse_missing_resource` | Omitting `resource` for `mcp` returns `invalid_params`. |
| `refuse_malformed_resource` | A resource URL with a fragment returns `address_refused`. |
| `refuse_resource_for_other_provider` | Supplying `resource` for `openai` returns `invalid_params`. |

The recorder uses the desktop login test rig and an in-memory HTTPS transport
for MCP discovery, dynamic client registration, the hosted client document and
token exchange. The document reply contains the frozen v1 bytes. Discovery hosts,
registered clients, codes and tokens are synthetic; no provider or browser is contacted.
The vault binds its normal loopback listener, but the recorder supplies the
synthetic authorization code and live state through `login.complete`, then
captures `login.watch`. It verifies each stored resource before asking
`connect.describe` for the connected status. The hosted and ordinary logins are
seeded with synthetic credentials; Notion's public catalog URL is displayed but
not contacted.

Session ids come from the rig's deterministic entropy, and the recorder fixes
the inventory's timestamps and incarnations before listing it. In the emitted
replies, only the OAuth state, PKCE challenge, callback port and watch process
epoch are replaced with fixed values; every other reply byte is kept as
emitted. The URLs are examples, not links for starting a sign-in.

Generate the files on the build server with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --bin ck-claustrum desktop_mcp_signin_samples_regenerate_byte_for_byte
```

Return `cases.json` and `SHA256SUMS` from the build. Without the environment
variable, the same test regenerates the recording in memory and checks both
files byte for byte.
