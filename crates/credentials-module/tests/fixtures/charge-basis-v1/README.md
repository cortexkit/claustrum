# Charge basis v1

An absent `charge_basis` and `charge_basis_source` pair means unknown. A vault
that cannot classify a sign-in does not send either field; readers must not
treat absence as a plan-covered sign-in.

- `scoped.json`: routed `credential.list_scoped` and `auth.watch_scoped`
  replies. The cases cover every source, a missing plan and an unknown
  catalog basis falling through to the method, an unavailable catalog, and
  the digest wakes for a catalog update, an expiring plan claim, and a cleared
  override. Watch
  epochs are normalized because they belong to the producing process.
- `admin.json`: signed admin and trusted-desktop replies, including the
  Careful safety-level confirmation and the refusal cases. Logical request
  bodies are included without the challenge or MAC. No real credentials or
  operator identities are used.
- `cli.json`: raw stdout from `ck auth list --json` against a synthetic vault.
  The fixture fixes the credential incarnations before collecting stdout.

The tests compare each sample byte-for-byte and check `SHA256SUMS`. To record
all three, run on Linux from the repository root:

```sh
CK_EMIT_CHARGE_BASIS_V1=1 cargo test --locked -p credentials-module \
  --features test-support --bin ck-claustrum charge_basis_sample
CK_EMIT_CHARGE_BASIS_V1=1 cargo test --locked -p credentials-module \
  --features test-support --test cli_list_json charge_basis_sample
(cd crates/credentials-module/tests/fixtures/charge-basis-v1 && \
  sha256sum admin.json cli.json scoped.json > SHA256SUMS)
```
