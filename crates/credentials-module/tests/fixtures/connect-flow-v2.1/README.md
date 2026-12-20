# Connection flow v2.1 samples

This recording keeps the cases and statement versions from [v2](../connect-flow-v2/README.md).
The vault's member remains `fed-computer:0000000000000000000000000000000a` and the machine id
in saved-key grant records is `0000000000000000000000000000000b`. In
`mixed-flow-and-connection-batch` and `desktop-mixed-install-partial-outcome`, the member id
in the connection statement and the machine id in the saved-key grant name the same computer
without sharing a value. An unsigned Desktop approval uses the member suffix as its
confirmation fingerprint, not the machine id.

Regenerate `cases.json` and `SHA256SUMS` with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum connect_flow_v2_samples_are_pinned
```

Without the environment variable, the test compares both files byte for byte.
