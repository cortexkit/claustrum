# Local recovery transfer approval v1

`cases.json` records `approver.transfer_allow` on a direct, unscoped route
from this computer's Alfonso. The handler runs against an isolated test vault
without an approval key and a simulated Approvals service. The test clock
and the process signer's scalar are fixed only for these recordings. The
recorded public key is its uncompressed P-256 SEC1 point; the fingerprint
is SHA-256 of that point, in lower-case hex.

The allowed call returns the canonical envelope and a minimal ASN.1 DER
ECDSA signature, both in unpadded base64url. The test reads the exact envelope
against the statement with `cingulate-statements` and verifies the signature
without re-encoding the envelope. The former desktop path appears in
`../recovery-transfer-v1/approver-sign.json` and the imported
Approvals recordings; those bytes do not describe the current desktop path.

`feature_questions` contains the separate phone and desktop requests, in
that order regardless of which request the service saw first. The phone
question lists paired eligible devices; the desktop question has no device
list and includes `vault-recovery-transfer-local`.

The producer test pins both files. To regenerate from the workspace root:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --features credentials-core/test-support --lib recovery_transfer_allow_pins_producer_samples
```
