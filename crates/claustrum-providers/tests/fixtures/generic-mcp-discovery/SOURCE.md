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
