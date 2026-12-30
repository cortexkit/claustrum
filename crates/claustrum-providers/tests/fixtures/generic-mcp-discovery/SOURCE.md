# Public MCP OAuth discovery responses

Captured on 2026-12-13 (UTC date on the Linux build server). Values and bodies below were captured unchanged. The challenge files contain only the public `WWW-Authenticate` value from the POST, not any other headers.

| File | Request URL | SHA-256 |
|---|---|---|
| `notion-challenge.txt` | https://mcp.notion.com/mcp | `3b9333ec9007afb425f7b4cfd8b7e5f4052525098f27c53a5da5fb2fa33d525d` |
| `notion-resource.json` | https://mcp.notion.com/.well-known/oauth-protected-resource/mcp | `e5999dd6b0431676a0f4a9fc688ee8da7526cb9a26d3c2dbe20f6803ca7500d2` |
| `notion-issuer.json` | https://mcp.notion.com/.well-known/oauth-authorization-server | `62d06d22dbdc5febd44afa4cb9b5bda030ce9dcc432fcc5d4e2a89f3b278eded` |
| `linear-challenge.txt` | https://mcp.linear.app/mcp | `bfc0eff35718e57b3784d49892032a5b918e516464dab73ec2704b7df77f7ed5` |
| `linear-resource.json` | https://mcp.linear.app/.well-known/oauth-protected-resource/mcp | `e3325bb8652b7855922bbe682f1ecc4a34f97dbc60895d078c188833d8e3c97a` |
| `linear-issuer.json` | https://mcp.linear.app/.well-known/oauth-authorization-server | `b0697cab11526537eeb260afcf48ada801c15c0c2cd9c736edf03e5e25d0272b` |

The authorization-server metadata below was read on 2026-12-23 (UTC) from the Linux build server, also unchanged. It shows on which hosts well-known servers keep their sign-in page and token address.

| File | Request URL | SHA-256 |
|---|---|---|
| `cloudflare-issuer.json` | https://mcp.cloudflare.com/.well-known/oauth-authorization-server | `fd114fb3f158c6c9abad3cfa33a893cf575e77e13419b9559d514d733943ee58` |
| `datadog-issuer.json` | https://mcp.datadoghq.com/.well-known/oauth-authorization-server/v1/mcp | `0b69fd0b67a343bc5c557e0dcdd930bb7e94573592c0c26daa9fab1fdb3e6a13` |
| `dropbox-issuer.json` | https://www.dropbox.com/.well-known/oauth-authorization-server | `48a3eee9f604053a768a2741226a1bd349db64a254f4a80543bbee636d176782` |
| `incident-io-issuer.json` | https://mcp.incident.io/.well-known/oauth-authorization-server/mcp | `d88a31d6d60586f4eadf9bce1bc29119e7dffafe736051203e66bd851179351c` |
| `pagerduty-issuer.json` | https://app.pagerduty.com/.well-known/oauth-authorization-server/global/oauth/anonymous | `9bf1e7339a79a28063baa02739bc2a3994bae3f43862bcda99d518330838effc` |
| `ramp-issuer.json` | https://mcp.ramp.com/.well-known/oauth-authorization-server | `cf18a1b27bacfd41b4a9fb41179d019643692418d67de5e68b999cdb4e8af1bf` |
| `semrush-issuer.json` | https://oauth.semrush.com/.well-known/oauth-authorization-server | `1a8d2984573e2a008b3cbafe5943cc47c0df411d900b785b287d0128e6c155bc` |
| `sentry-issuer.json` | https://mcp.sentry.dev/.well-known/oauth-authorization-server | `3ba2ee6aa5612bddc02365a11b825830585f092efa1a38dfab9d975fa7a52d68` |

## Reduced compatibility cases

`compatibility-cases.json` carries reduced replays of the discovery observations
for AWS, Raindrop, Confidence, You.com, Profound, Adobe, Fathom and the delegated
authorization used by VideoGen and Aleph. It preserves the reported host, path,
query and challenge differences; unreported values are stand-ins, not live
endpoint addresses or verbatim captures.

`dynamic-registration-cases.json` retains the reported Pulumi change from `none`
to `client_secret_post` and the Coda secret-expiry field. The expiring example
uses `client_secret_post` to exercise expiry for that method. All client values
and the absolute expiry timestamp are inert stand-ins.
