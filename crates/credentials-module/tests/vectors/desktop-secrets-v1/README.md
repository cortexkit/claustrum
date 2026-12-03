# desktop-secrets-v1

Samples for the trusted desktop Secrets page: `secret.list`, `admin.secret_put`
and `admin.secret_revoke_grant` through `operator.op`, both `secret.delete`
steps, and the home-role and admission refusals. The contract is
`docs/wire-contract-v1.md`, § 15 (`secret.list`, `secret.delete`) and § 20
(`operator.op` carrying `admin.secret_put` and `admin.secret_revoke_grant`);
the delete commit is the development form in "Development desktop approvals".

| File | What it is |
|---|---|
| `list.result.json` | The inventory: `desktop-key` with one grant, `desktop-login` with none. |
| `list.refused.not-home.json` | Refused: this vault is not the secrets home. |
| `list.refused.unstamped.json` | Refused: the route has no desktop stamp. |
| `put.stored.json` | `admin.secret_put` stored `desktop-key`. |
| `put.refused.unstamped.json` | Refused: the route has no desktop stamp. |
| `revoke.result.json` | `admin.secret_revoke_grant` revoked the grant. |
| `revoke.refused.unstamped.json` | Refused: the route has no desktop stamp. |
| `delete.statement.json` | Step 1: the delete statement awaiting approval. |
| `delete.statement.refused.not-home.json` | Refused: this vault is not the secrets home. |
| `delete.statement.refused.unstamped.json` | Refused: the route has no desktop stamp. |
| `delete.commit.development.json` | Step 2: the development commit granted the delete. |
| `delete.commit.refused.setting-off.json` | Refused: development approvals are off. |
| `delete.commit.refused.unstamped.json` | Refused: the route has no desktop stamp. |
| `SHA256SUMS` | SHA-256 of the thirteen JSON files. |

All fourteen are written by the `desktop_secrets_*` tests in
`crates/credentials-module/src/secret_home_vectors_tests.rs`, which fail when a
file differs from what the handlers produce. Never edit them by hand;
regenerate with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum desktop_secrets
```

- The clock is fixed at 1700000000000 (2023-11-14T22:13:20Z) so the bytes
  repeat. The grant id (`01HF7YAT000000000000000001`), the delete request id
  (`01HF7YAT000000000000000002`) and the secret incarnations are fixed too.
- `put.stored` is the exception: each put mints a fresh incarnation, so the
  pinned reply keeps the incarnation minted when it was recorded. The generator
  reuses that recorded value on every run, so regeneration never churns this
  file; only a changed reply shape rewrites it.
