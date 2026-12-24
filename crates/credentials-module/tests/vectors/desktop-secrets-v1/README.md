# desktop-secrets-v1

Samples for the trusted desktop Secrets page: `secret.list`, `admin.secret_put`
and `admin.secret_revoke_grant` through `operator.op`, both `secret.delete`
steps, and the home-role and admission refusals. The contract is
`docs/wire-contract-v1.md`, § 15 (`secret.list`, `secret.delete`) and § 20
(`operator.op` carrying `admin.secret_put` and `admin.secret_revoke_grant`);
the delete commit is the development form in "Development desktop approvals".
The unstamped requests receive the `operator_carrier_required` route Error.

| File | What it is |
|---|---|
| `list.result.json` | The inventory: `desktop-key` with one grant, `desktop-login` with none. |
| `list.refused.not-home.json` | Refused: this vault is not the secrets home. |
| `list.refused.unstamped.json` | Refused: the route has no desktop stamp. |
| `put.stored.json` | `admin.secret_put` stored the API key `desktop-key`. |
| `put.site-login.stored.json` | Stored a single-origin site login without a one-time-code URI. |
| `put.site-login.with-otp.stored.json` | Stored a single-origin site login with a TOTP URI. |
| `put.sudo.stored.json` | Stored a local sudo password for `root`. |
| `put.sudo.refused.invalid-target.json` | Refused an empty sudo `user` with `invalid_credential_id`. |
| `put.sudo.refused.setting-off.json` | Refused a valid sudo request with `secret_local_programs_disabled`. |
| `put.refused.unstamped.json` | Refused: the route has no desktop stamp. |
| `revoke.result.json` | `admin.secret_revoke_grant` revoked the grant. |
| `revoke.refused.unstamped.json` | Refused: the route has no desktop stamp. |
| `delete.statement.json` | Step 1: the delete statement awaiting approval. |
| `delete.statement.refused.not-home.json` | Refused: this vault is not the secrets home. |
| `delete.statement.refused.unstamped.json` | Refused: the route has no desktop stamp. |
| `delete.commit.development.json` | Step 2: the development commit granted the delete. |
| `delete.commit.refused.setting-off.json` | Refused: development approvals are off. |
| `delete.commit.refused.unstamped.json` | Refused: the route has no desktop stamp. |
| `SHA256SUMS` | SHA-256 of the eighteen JSON files. |

All nineteen are written by the `desktop_secrets_*` tests in
`crates/credentials-module/src/secret_home_vectors_tests.rs`, which fail when a
file differs from what the handlers produce. Never edit them by hand;
regenerate with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum desktop_secrets
```

- The clock is fixed at 1700000000000 (2023-11-14T22:13:20Z) so the bytes
  repeat. The grant id (`01HF7YAT000000000000000001`), the delete request id
  (`01HF7YAT000000000000000002`) and the secret incarnations are fixed too.
- Each successful put returns a fresh `incarnation`, the identifier for that
  version of the stored secret. The generator reuses the identifier in the
  corresponding recorded reply so its bytes stay stable across runs.
- `put.stored.json` predates the service-key length rule; replace only its material with a longer synthetic key when replaying it on a current vault.

## Building a put request

Send `operator.op` on the stamped desktop route with `op: "admin.secret_put"`,
`v: 2`, `name`, `kind`, `material_b64url`, and the scope fields below in `params`.
Use the `name` shown in each sample and omit fields not used by its scope.

| `kind` | Scope fields in these samples | Material fields in order |
|---|---|---|
| `agent_api_key` | `host: "x.test"`, `location: "authorization_bearer"` (optional `path_prefix` omitted) | Raw API key bytes: `fixture-only`. |
| `site_login` | `origin: "https://login.example.test"` | UTF-8 username `desktop-user`, password `fixture-only-password`, then an empty field or `otpauth://totp/Example:desktop-user?secret=JBSWY3DPEHPK3PXP&issuer=Example` for the TOTP sample. |
| `local_program` | `program: "sudo"`, `use: "sudo_password"`, `targets: [{"user":"root"}]` (the invalid-target sample uses `""` instead of `"root"`) | One UTF-8 password field: `fixture-only-password`. |

To build `material_b64url`, start with the ASCII tag
`ck-secret-deposit-plaintext/v1`, followed by the material fields in the table.
Encode each field, **including the tag**, as an unsigned 64-bit little-endian
byte length followed by exactly that many bytes. For a login without a TOTP
URI, write the zero length and no URI bytes; do not omit the length. Base64url
encode the whole buffer without padding. See § 20 (`operator.op`) and
[§ 15, Binary byte layouts](../../../../../docs/wire-contract-v1.md#binary-byte-layouts)
in the wire contract.
