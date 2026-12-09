# Vendored provider list: Fusiform

Copied byte-for-byte from `cortexkit/fusiform`'s published provider list. Release binaries
embed these exact bytes; the vault reads only provider ids and display facts, never
authorization, hosts or credential groups. The `models.dev` entries originate from the
MIT-licensed models.dev catalog; Fusiform also supplies manually maintained `hand_kept`
entries.

Never edit or reformat `providers-v1.json`. To refresh it, copy the published file from a
reviewed Fusiform commit and update this table. The embedded-byte hash test in
`src/fusiform_providers.rs` checks the sha256 pin below.

| file | source URL | commit | sha256 | fetched (UTC) |
|---|---|---|---|---|
| `providers-v1.json` | <https://raw.githubusercontent.com/cortexkit/fusiform/886bfbb3/test-vectors/providers-v1.json> | `886bfbb3` | `3ac71f0b9dc88174f90eefafa43c2ba2e2e6a602f8f40f5a5916a7f639544b85` | 2026-12-09 |

The initial pin, `6ee693a6b093b0d488cfb06ec2ca3bf57bbe4925`, had no provider
entry for these existing API-key rows: `kiro`, `qianfan`, `qwen-portal`,
`singularityapi-dev`, `singularityapi-tech`, `typesafe`, `yolo-auto`, `tavily`,
`kagi`, `exa`, `parallel`, `brave`, `firecrawl`, `jina`, `tinyfish`, and `searxng`.

Fusiform's revision `a1983387bd35aa56530994e837727a364aa69110` published six
additional manually maintained (`hand_kept`) identities: `kiro`, `qianfan`, `typesafe`,
`yolo-auto`, `singularityapi` (the `singularityapi-dev` row), and
`singularityapi-reserved` (the `singularityapi-tech` row).

An earlier refresh copied 64,486 bytes unmodified and contained 244 providers. It added
`qwen-portal` and the separate Fire Pass offering, `fireworks-fire-pass`, as
`hand_kept` identities. Fire Pass is distinct from `fireworks-ai`, with its own
key, routes and billing.

Revision `638a4064e120332f9fe9d038eeb24eb92b3daeee` published the nine search
identities and BytePlus, bringing the list to 254 providers.

Revision `2b875148e286d14c2747cf29ddcf1ec7ebebd63a` contains 255 providers.
It added the manually maintained `kimi-for-coding`
web-search offering, "Kimi Code". The existing Kimi Code key keeps its
`kimi-code-plan-global` model identity and routing defaults. The search offering is
recorded in `FUSIFORM_PROVIDER_SKIPS` in `src/catalog.rs`. Search routing does not
select credentials by provider id, so the key does not need the search offering id.

The current refresh copies 92,570 bytes unmodified and contains 352 providers.
It removes `ai21` (withdrawn when models.dev dropped the provider), `clarifai`,
`jad-ai`, and `llmtech`, and adds the `models.dev` ids `amd-tokenlab`, `gnani`,
`kimchi`, `saygm`, `subq`, `tencent-token-plan-intl`, and `tokenharbor`. The
existing catalog drops its `ai21` row, gains rows for the six new checkable
providers (`tencent-token-plan-intl` is a documented skip: its plan terms forbid
API calls outside its listed tools), and drops the `clarifai`, `jad-ai`, and
`llmtech` skips whose ids upstream withdrew. It also updates display facts for
40 entries: new documentation hosts for `agnes`, `cloudferro-sherlock`, `crusoe`,
`echo`, `evroc`, `hetzner`, `hubris`, `inferx`, `kimi-code-plan-global`, `liquid`,
`minimax-cn`, `moonshotai`, `moonshotai-cn`, `morph`, `nodecode`, `pioneer`,
`privatemode-ai`, `runinfra`, and `wandb`; renamed `amd` to "AMD Token Lab
(China)", `liquid` to "Architect Inference", `privatemode-ai` to "Privatemode",
and `xai` to "SpaceXSI"; the `github-copilot` key variable to
`COPILOT_GITHUB_TOKEN`; and output modalities for `alibaba-token-plan`,
`alibaba-token-plan-cn`, `amazon-bedrock`, `cloudflare-workers-ai`, `databricks`,
`deepinfra`, `empiriolabs`, `inference`, `minimax-cn-coding-plan`,
`minimax-coding-plan`, `nvidia`, `ofox`, `qiniu-ai`, `tinfoil`, `tokenrouter`,
`volcengine`, `watsonx`, and `zhipuai`.
