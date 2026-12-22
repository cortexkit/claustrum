# Grant card display names: producer samples

Each JSON file is the complete `params` object of one `consent.request` that the
vault sent to a stand-in Approvals whose catalog lists `grant-subject-names/v1`.
The member `grant.subject_names` is not signed and is only for display. See
"Display names on grant cards" in [the wire contract](../../../../../docs/wire-contract-v1.md).

| File | Card |
|---|---|
| `migration-consent-request.json` | The bot migration card: three bots in four rows. Two rows name the same bot, so `subject_names` has three entries. |
| `proposal-consent-request.json` | The card for one new repository of one bot. |
| `secrets-switch-consent-request.json` | The re-approval card of the secrets switch: a batch (`grant.records`) of six records, one for an agent using a secret, four for automations using a secret, and one for an automation using a saved key. Only the saved key has an entry in `subject_names`. |

All ids, names and keys are invented. The migration sample starts from a stored
batch that the test writes; its retry and filing code is the vault's own. For the
proposal sample, the test replaces the random grant id with zeros and recomputes
the payload digest in the record. The secrets switch sample uses fixed record ids
and is otherwise unchanged. The tests use a fixed clock.

## Verify or regenerate

From the workspace root:

```sh
cargo test --locked -p credentials-module --features credentials-core/test-support \
  --bin ck-claustrum -- subject_names
cd crates/credentials-module/tests/fixtures/grant-subject-names-v1
shasum -a 256 -c SHA256SUMS
```

To regenerate, set `CK_EMIT_GRANT_SUBJECT_NAMES_SAMPLES=1` for the first command,
then replace the last one with `LC_ALL=C shasum -a 256 *.json > SHA256SUMS`.
