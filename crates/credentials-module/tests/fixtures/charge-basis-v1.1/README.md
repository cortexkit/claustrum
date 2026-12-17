# Charge basis v1.1

An absent `charge_basis` and `charge_basis_source` pair means unknown, not
subscription-included. The v1 recordings remain unchanged.

- `scoped.json`: routed `credential.list_scoped` and `auth.watch_scoped`
  cover every source, plan-to-method fallbacks, an unavailable catalog, and
  watch wakes on a catalog update, a plan expiry and a cleared override.
  Watch epochs are fixed for the recording.
- `admin.json`: signed admin and trusted-desktop replies, including the
  Careful confirmation, refusals, and Desktop writes with a matching or
  stale incarnation. The logical request bodies omit the challenge and its
  message authentication code.
- `cli.json`: raw stdout from `ck auth list --json` against a synthetic vault.
  The fixture fixes the credential incarnations before collecting stdout.
- `connectors.json`: trusted-desktop `connectors.list` response with local
  override, plan, method and unknown rows. The remote copy omits both fields
  even though its plan has a catalog claim.

The tests drive the real handlers with synthetic values and pin the resulting
bytes and checksums. To regenerate all four samples and `SHA256SUMS`, run the
recording tests serially on Linux from the repository root:

```sh
CK_EMIT_CHARGE_BASIS_V1_1=1 cargo test --locked -p credentials-module \
  --features test-support --bin ck-claustrum charge_basis_sample -- --test-threads=1
CK_EMIT_CHARGE_BASIS_V1_1=1 cargo test --locked -p credentials-module \
  --features test-support --test cli_list_json charge_basis_sample -- --test-threads=1
```
