# Hosted MCP discovery recordings

Fetched over HTTPS on 2026-12-07 UTC from the network-enabled Linux runner.
Each unauthenticated MCP `initialize` returned HTTP 401 and pointed to the
protected-resource document in its `WWW-Authenticate` header. The JSON files
are the HTTP 200 response bodies from the following GET requests:

| Fixture stem | Protected resource | Authorization server |
|---|---|---|
| `atlassian` | <https://mcp.atlassian.com/.well-known/oauth-protected-resource/v2/mcp> | <https://auth.atlassian.com/.well-known/oauth-authorization-server/VCeDsk8ZHncYF1g234fKtc4lNipbBhu3> |
| `canva` | <https://mcp.canva.com/.well-known/oauth-protected-resource/mcp> | <https://mcp.canva.com/.well-known/oauth-authorization-server> |
| `stripe` | <https://mcp.stripe.com/.well-known/oauth-protected-resource> | <https://access.stripe.com/.well-known/oauth-authorization-server/mcp> |
| `vercel` | <https://mcp.vercel.com/.well-known/oauth-protected-resource> | <https://vercel.com/.well-known/oauth-authorization-server> |
| `figma` | <https://mcp.figma.com/.well-known/oauth-protected-resource> | <https://api.figma.com/.well-known/oauth-authorization-server> |
| `supabase` | <https://mcp.supabase.com/.well-known/oauth-protected-resource/mcp> | <https://api.supabase.com/.well-known/oauth-authorization-server> |

Figma's challenge named `scope="mcp:connect"`; the other challenges did not
name a scope. Stripe advertises its protected resource without a trailing slash.
Vercel advertises only `web_message.opener` as a response mode. The test replays
discovery and supplies an inert loopback callback; it does not confirm that
Vercel redirects to loopback in a live browser sign-in.
