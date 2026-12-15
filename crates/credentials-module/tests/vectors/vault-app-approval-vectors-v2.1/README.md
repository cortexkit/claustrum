# Paired approval samples for flow entries

`cases.json` records the vault's flow approval handlers. Approvals and
follow-up reads run on a `reserved:callosum` bind with
`federation.member_mapping` and `secret.phone_mapping` enabled so the vault
recognizes the paired approver. The `paired_desktop` cases use a `fed-app:` harness, no
`peer_build`, and the [v1] synthetic P-256 approval key. The `paired_phone`
cases use an attested `fed-phone:` harness (`peer_build: "production"`) and
a separate synthetic P-256 approval key. The Callosum rosters and the
registration params are fixture inputs. All values are synthetic.

Both approvers use the same flow requests, request ids and statement bytes
for the saved API key (`ck-secret-flow-credential-statement/v1`), connect
reference (`ck-secret-flow-connect-statement/v1`), and mixed cases. The
mixed case approves both entry types and an ordinary flow secret from one
install in a single signed `version` envelope. Each case starts with a
fresh vault. For `grant_conflict` the desktop approves the first of two
pending requests for different keys of the same provider and flow, then
the second approval returns a whole-reply `grant_conflict`.

Each case records `secret.list` after approval. That route lists ordinary
flow secret grants, not flow entry grants, so only the mixed case lists a
grant. Declines go to Approvals only; the vault request expires after 24 hours.

The recorder fixes the clock and the generated ids and incarnations that
appear in signed bytes or reads. Regenerate from the repository root:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module \
  --features credentials-core/test-support app_approval_samples_flow_entries_v2_1_regenerate_byte_for_byte
```

The same test without the environment variable checks `cases.json` and
`SHA256SUMS` byte for byte.

[v1]: ../vault-app-approval-vectors-v1/README.md
