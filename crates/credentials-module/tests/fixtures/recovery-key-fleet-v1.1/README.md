# Fleet recovery key status samples, v1.1

`record-null.json` is the signed `vault-recovery-key` row published to the hub
stand-in when the vault has a fleet record signing key but no confirmed recovery
key. The envelope and signature domain are still v1. The original
[`recovery-key-fleet-v1`](../recovery-key-fleet-v1/) samples are unchanged.

The three `status-*.json` files are exact stdout from `ck auth status --json`
when a test server answers the CLI's `admin.status` request. For the CortexKit
Setup flow, `fleet_recovery_key_known: true` together with
`fleet_recovery_key_id: null` and `fleet_recovery_key_conflict: false` means no
paired peer keeps a key. Check this
computer's `recovery_key_id` and `recovery_change_pending` separately. `false`
does not mean the fleet has no key. The known value can revert to `false` at any
time, so read status again immediately before making a key.

To regenerate these exact bytes and `SHA256SUMS`, run both commands from the
repository root in order:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support,credentials-module/test-support --bin ck-claustrum publishes_signed_none_until_the_recovery_key_is_confirmed
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support,credentials-module/test-support --test status_json fleet_status_json_samples_distinguish_known_none_from_not_known_yet
```
