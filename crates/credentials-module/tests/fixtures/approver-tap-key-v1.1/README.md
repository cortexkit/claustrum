# The key for everyday permissions: producer samples v1.1

Every computer can have a second approval key. It signs everyday permissions after one press,
without the question "Verify it's you". The vault makes and keeps this key on macOS, Windows and
Linux, also if the app keeps the first key itself. A vault that can do this lists the capability
`approver-tap-key/v1`. If the capability is missing, do not offer a press.

`samples.json` holds calls of the four operations and the replies of the vault, and two calls of
`approver.sign` for the statement about the second key. The real request handler of the vault made
them. Test doubles give the answers of the person and of Connected Devices. All names are
invented. The contract is in the
[wire contract](../../../../../docs/wire-contract-v1.md#the-key-for-everyday-permissions).

Since version 1, one thing changed: all public websites are an everyday permission now
(`sign-all-websites`). An app does not decide this itself. It asks the function `everyday` of the
library `cingulate-grant`, version 0.6.5 or later. With an older version it uses the first key
for this permission, and that stays correct.

## How to start using the key

1. Call `approver.tap_key_create`. If there is a second key, you get the same key again.
2. Read `statement_b64url` and `tap_key_signature_b64url` in the reply. If they are missing, this
   computer has no registered approval key. Register the first key, then call
   `approver.tap_key_status`.
3. Let the first key sign the bytes of the statement. If the app keeps the first key, sign them
   there. If the vault keeps it, call `approver.sign`: alone, or together with a card as
   `tap_statement_b64url`. The person answers one question.
4. Send the statement with both signatures to `callosum.local_tap_key_register`.

From then on, `approver.tap_sign` signs one permission for each call. It asks nobody. If the reply
is `not_everyday`, use the first key and ask the person.

## The file

At the top are both public keys (the uncompressed P-256 points), the fingerprint of each key, and
the two ids of this computer. The keys are fixed test keys. Thus the signatures in the samples
never change. The signatures of a real vault change at each call.

Each entry of `cases` has:

- `case`: the name.
- `caller` and `request`: who called, and the exact `method` and `params`.
- `question`: the exact text that the person saw, or `null` if the vault asked nobody.
- `answer`: what the CortexKit service told the vault about the answer. The app does not see it.
- `connected_devices_calls`: what the vault sent to Connected Devices for this call.
- `frame` and `body`: the type of the reply frame and its body.

## Making the key

| Case | What it shows |
|---|---|
| `status-without-a-key` | There is no second key. |
| `create-before-the-first-key` | The reply has the public key only. There is no statement, because this computer has no registered approval key. |
| `status-with-both-keys` | The statement for the registered approval key, and the signature of the second key over it. |
| `create-again` | The same reply again. |
| `first-key-signs-the-statement` | The first key signs the statement alone. |
| `first-key-signs-a-card-and-the-statement` | One question, two signatures. |

## Signed

| Case | What it shows |
|---|---|
| `sign-a-connection` | A Fonso may read email in a connected account. |
| `sign-a-website` | A Fonso may use one website, with everything below it. |
| `sign-all-websites` | A Fonso may use all public websites. |

## Refused

The vault asks nobody in these cases.

| Case | Code | What is wrong |
|---|---|---|
| `refused-sign-without-a-key` | `approver_key_missing` | The vault holds no second key. |
| `refused-sign-a-bot` | `not_everyday` | This permission needs the first key. |
| `refused-sign-one-row-of-two` | `not_everyday` | Each row must be everyday, and one is not. |
| `refused-sign-for-the-vault-itself` | `not_everyday` | A press never gives a permission of the vault. |
| `refused-sign-for-the-first-key` | `text_not_signable` | The signing input has the fingerprint of the first key. |
| `refused-sign-another-decision` | `text_not_signable` | The payload keeps permissions as they are. It does not give one. |
| `refused-sign-another-record` | `text_not_signable` | The record and the signing input do not belong together. |
| `refused-sign-dated-ahead` | `text_not_signable` | The record is more than two minutes ahead of the clock. |
| `refused-sign-invalid-params` | `invalid_params` | Two members are missing. The reply is an `Error` frame. |
| `not-found-…` | `not_found` | Only this computer's marked desktop app can use these operations. |

## The end of the key

| Case | What it shows |
|---|---|
| `delete-the-first-key`, `status-after-the-first-key-went` | The second key goes together with the first key. |
| `delete` | The second key goes alone. |

## Check or write the samples again

```sh
cargo test --locked -p claustrum-daemon --lib approver_tap_key_pins_producer_samples
```

This test compares `samples.json` and `SHA256SUMS` byte for byte. To write both files again, set
`CK_EMIT_SECRET_VECTORS=1` for the same command. `SHA256SUMS` covers this file and `samples.json`.
