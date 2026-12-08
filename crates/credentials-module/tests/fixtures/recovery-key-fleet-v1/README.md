# Fleet recovery key fingerprint samples, v1

`record.json` is the exact value published by the vault to the hub stand-in at
startup. The test uses a synthetic Ed25519 signing key and checks the signature
over the exact body bytes with the recovery-key domain. Only the recovery key
fingerprint is published. `status-online.json` and `status-offline.json` are
exact stdout from `ck auth status --json` when the routed stand-in supplies the
fleet fingerprint and when no daemon answers, respectively.

`SHA256SUMS` pins the three JSON files. To regenerate deliberately from the
repository root, run these commands in order and return the generated files:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --all-features --bin ck-claustrum publishes_the_confirmed_fingerprint_at_start_and_reseeds_a_new_hub
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --all-features --test status_json fleet_status_json_samples_are_recorded_online_and_offline
```
