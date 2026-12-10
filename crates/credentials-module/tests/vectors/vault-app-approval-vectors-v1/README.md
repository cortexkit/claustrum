# Paired desktop approval samples

`cases.json` records replies from the vault's route handlers for a Callosum
`reserved:callosum` bind with a `fed-app:` harness and no `peer_build` mark.
Both vault mapping gates are on. All values are synthetic. The test scripts
Callosum's `paired_devices_read`; the included roster bodies are input fixtures,
not recordings from Callosum. SHA-256 is over the raw SEC1 approval public key.

Registration uses both public keys. The missing-proof registration uses the
`missing` roster, and the mismatched registration and changed-proof access replay
use `different`; all other cases that reach Callosum use `matching`. The
unregistered-key case runs before the successful registration. The two successful
answers use the fixed statements included in the sample.

Regenerate with `CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module
--features credentials-core/test-support app_approval_samples_regenerate_byte_for_byte`.
The same test without the environment variable checks the recordings and their
`SHA256SUMS` byte for byte.
