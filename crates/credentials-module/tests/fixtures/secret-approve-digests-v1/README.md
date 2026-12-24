# `secret.approve` with one signature for a whole card

A card can ask for several signed things: grant records and one approval envelope of the
vault. The device signs once, over the list of their digests, and sends the list to the vault
in `digests`. These are calls and replies of the vault's real handler for that form. The
contract is "One signature for a whole card" in `docs/wire-contract-v1.md`. A vault that
takes the member advertises `signature-list/v1`.

`cases.json`:

- `vault_member_id`, `fleet_id`: the vault that answers. It uses fleet permissions.
- `devices`: the three approval keys that the vault knows, each with its public key, its
  fingerprint (the SHA-256 of the public key's bytes) and the route it calls on. The private
  keys are test keys.
- `record_b64url`: 31 grant records, as they stand in a card. The SHA-256 of each one's decoded
  bytes is a digest that the lists use.
- `cases`, in the order in which the vault got them:
  - `case`: `<route>.<name>`; `at_ms`: the vault's clock;
  - `statement_b64url`: the statement that the envelope answers;
  - `signed_text`: the exact text that `signature_b64url` was made over. A case without that
    member still names the text that belongs to its list;
  - `request`: the method and params; `reply_frame_type` and `reply`: the answer.

The vault asked the person nothing in any of these cases.

| Name | What it shows | Answer |
|---|---|---|
| `list_of_2`, `list_of_32` | the envelope with 1 and with 31 grant records | `granted` |
| `list_of_2_sent_again` | the same bytes one millisecond before 24 hours after the request's end | the first reply again |
| `envelope_digest_missing` | a good signature over a list of two records without the envelope | `approval_invalid` |
| `list_of_1` | the envelope's digest alone; one signed thing has its own form | `approval_invalid` |
| `not_ascending`, `digest_twice` | each digest must be greater than the one before it | `approval_invalid` |
| `single_signature_with_digests` | a signature over the envelope alone, sent with a list | `approval_invalid` |
| `list_signature_without_digests` | a signature over the list, sent without it | `approval_invalid`; on `this_computer` `invalid_params`, because the app's form without a list has no signature |
| `digests_without_signature`, `digests_null` | a mistyped call | `invalid_params` (an error frame) |
| `this_computer.key_of_another_device` | a paired desktop's key on this computer's own route | `approval_invalid` |
| `this_computer.removed_key` | Connected Devices no longer lists this computer's key | `pairing_revoked` |

The routes are `phone` (a P-256 key), `paired_desktop` (an RSA-2048 key) and `this_computer`,
the trusted desktop app on the vault's own computer (a P-256 key).

Record the files again from the handler:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum secret_approve_digests_samples_are_recorded_from_the_real_routes
```
