# `approver.sign` for "Allow again": producer samples v1

A person can say a lasting "Don't allow". It is a `fleet-deny/v1` record. To take it back, one of
the person's own devices signs a `fleet-deny-lift/v1` record. If this computer's approval key is
in the vault, the app calls `approver.sign` for that. A vault that can do this lists the
capability `approver-sign-lift/v1`. If the capability is missing, do not send `denies`: an older
vault refuses the call as `invalid_params`.

`samples.json` holds calls of `approver.sign` and the replies of the vault. The real request
handler of the vault made them. Test doubles give the answers of the person. All names are
invented. The contract is in the
[wire contract](../../../../../docs/wire-contract-v1.md#taking-back-a-lasting-dont-allow). The
samples of all other calls are in [`approver-key-v1`](../approver-key-v1/).

## How to make the call

1. Make the lift. Name each deny with its id and its digest. Sort the entries by id.
2. Set the time of the lift. It must not be before the time of a deny in it. It can be at most
   two minutes ahead of the clock of this computer.
3. Use the same `fleet_id`, `issuer` and `computers` in the lift as in its denies. Make one lift
   for each different set of computers.
4. Put the signing input of the lift in `input_b64url`. The signer is `device`, with the
   fingerprint of the approval key.
5. Put the canonical bytes of the lift in `statements_b64url`. It is the only entry.
6. Put one entry in `denies` for each entry of `lifts`. Keep the same order. `record_b64url` is
   the deny, and `payload_b64url` is the payload of the deny. Use the canonical bytes, in base64url
   without padding.
7. Do not send `payloads_b64url`, `envelope` or `tap_statement_b64url`.

One call signs one lift. The reply has one `signature_b64url`.

## The file

At the top are the public key (`public_key_b64url`, the uncompressed P-256 point), its
`key_fingerprint`, and the two ids of this computer. The key is a fixed test key. Thus the
signatures in the samples never change. The signatures of a real vault change at each call.

Each entry of `cases` has:

- `case`: the name.
- `caller` and `request`: who called, and the exact `method` and `params`.
- `question`: the exact text that the person saw, or `null` if the vault asked nobody.
- `answer`: what the CortexKit service told the vault about the answer. The app does not see it.
- `connected_devices_calls`: always empty here.
- `frame` and `body`: the type of the reply frame and its body.

## Signed

| Case | What it shows |
|---|---|
| `sign-lift-one` | A lift of one deny. The deny counts on all computers. |
| `sign-lift-several` | A lift of three denies: for one Fonso, for a project, and for each Fonso. The question names the first one and gives the number of all. |
| `sign-lift-this-computer` | The deny counts on this computer only. The question names no computer. |

## Refused

All cases but the last two give `text_not_signable`, and the vault asks nobody. `detail.index` is
the position in `denies` of the entry with the fault. If there is no `detail`, the fault is not in
one entry.

| Case | What is wrong |
|---|---|
| `refused-lift-denies-missing`, `refused-lift-denies-too-short`, `refused-lift-denies-too-long` | `denies` does not have one entry for each entry of the lift. |
| `refused-lift-denies-in-another-order` | The entries are correct, but not in the order of the lift. |
| `refused-lift-another-deny-with-the-same-id` | The id is correct, but the digest is not. |
| `refused-lift-payload-of-another-deny` | The deny names a different payload. |
| `refused-lift-record-not-canonical`, `refused-lift-payload-not-canonical` | There is a space after the canonical bytes. |
| `refused-lift-dated-before-a-deny` | The lift is older than a deny in it. Other computers would ignore it. |
| `refused-lift-dated-ahead` | The lift is more than two minutes ahead of the clock. |
| `refused-lift-other-computers-than-a-deny` | The `computers` of the lift and of the deny are different. |
| `refused-lift-beside-payloads`, `refused-lift-beside-an-envelope`, `refused-lift-beside-a-second-key-statement` | A lift is signed alone. |
| `refused-lift-in-a-list` | There is no `signature-list/v1` for a lift. |
| `refused-lift-denies-beside-a-permission` | `denies` is only for a lift. |
| `refused-lift-for-another-key` | The signing input has the fingerprint of a different key. |
| `refused-lift-invalid-params` | An entry of `denies` has no `payload_b64url`. The reply is an `Error` frame. |
| `refused-lift-declined` | The person said no. |

## Check or write the samples again

```sh
cargo test --locked -p credentials-module --features credentials-core/test-support \
  --bin ck-claustrum approver_sign_lift_pins_producer_samples
```

This test compares `samples.json` and `SHA256SUMS` byte for byte. To write both files again, set
`CK_EMIT_SECRET_VECTORS=1` for the same command. `SHA256SUMS` covers this file and `samples.json`.
