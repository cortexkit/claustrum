# Trusted Desktop approval of local fleet cards, v1.1

The case order and handler calls are unchanged from [v1](../desktop-fleet-local-v1/README.md).
The vault's member remains `fed-computer:0000000000000000000000000000000a` and the grant
records target machine `0000000000000000000000000000000b`. The confirmation fingerprint
from `secret.home` and the unsigned Desktop approvals still use the member suffix.

Regenerate `cases.json` and `SHA256SUMS` with:

```sh
CK_EMIT_DESKTOP_FLEET_LOCAL_SAMPLES=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum desktop_fleet_local_samples_are_pinned
```

Without the environment variable, the test compares both files byte for byte.
