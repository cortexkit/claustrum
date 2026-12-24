# This computer's approval key in the vault: producer samples v1

`samples.json` holds calls of `approver.key_status`, `approver.key_create`, `approver.sign`
and `approver.key_delete` and the vault's real replies, recorded through the module's own
request handler. The desktop app builds its client from them. Stand-ins supply Connected
Devices and the person's answers to "Verify it's you"; all names are synthetic. The contract
is in the
[wire contract](../../../../../docs/wire-contract-v1.md#this-computers-approval-key-in-the-vault).

At the top of the file are the public key (`public_key_b64url`, the uncompressed P-256 point),
its `key_fingerprint` (SHA-256 of those 65 bytes), and this computer's two ids. The key is a
fixed test key, so the public key, the texts and the signatures never change. A real vault
makes a random key. Nobody should expect a real signature to be repeatable.

Each entry of `cases` has:

- `case`: its name.
- `caller` and `request`: who called, and the exact `method` and `params`.
- `question`: the exact text the person saw in "Verify it's you", or `null` when nobody was
  asked. The vault shows a Fonso's name with the end of its id when Agents and Projects knows
  the name, a bot's name when the vault knows it, and times in this computer's time zone (one
  hour ahead of UTC in the samples). Names never change what is signed.
- `answer`: what the CortexKit service told the vault about the answer. It is not part of the
  reply, and Alfonso never sees it.
- `connected_devices_calls`: what the vault asked of Connected Devices. It is not part of the
  reply either.
- `frame` and `body`: the kind of the reply frame and its body. Only malformed parameters give
  an `Error` frame. Every other refusal is a `Response` with `result.error`.

## Cases

| Case | What it shows |
|---|---|
| `status-*` | `held` only while Connected Devices and the vault list the key as this computer's. |
| `create`, `create-again` | The same key both times. The vault registers it each time, which repairs a first try that broke off. |
| `refused-create-*` | `approver_registration_unavailable` may be tried again. `approver_registration_refused` names the key that is registered instead, when there is one. |
| `sign-permission-*` | Permission records: `statements_b64url` holds the record and `payloads_b64url` its grant payload. `sign-permission-bundle` has 39 permissions. In `sign-permission-bot-without-names` nobody knows the names, so the question shows the ids. |
| `sign-card-*` | One question and one signature for a whole card. `input_b64url` is the `signature-list/v1` text with the sorted digests of all parts; the records stay in the card's order. `sign-card-keys-and-connection` has three records and the envelope for one connection. |
| `sign-secret-*`, `sign-local-*`, `sign-automation-*` | `ck-secret-use-envelope/v1` with its statements. `sign-automation-three-items` answers three requests with one envelope. |
| `sign-bot-repository`, `sign-plugin-*`, `sign-recovery-passkey` | The envelopes about one request. |
| `refused-sign-*` | Every refusal of `approver.sign`. `question` shows which ones come before anybody is asked. `detail.index` names the record or payload at fault, `detail.part` the envelope of a card. |
| `not-found-*` | A phone, a paired computer's Alfonso, and a direct connection that the CortexKit service hasn't marked as Alfonso. |
| `delete*` | The key is gone at once, also while Connected Devices is away. The vault repeats the withdrawal by itself. |

The one-time action signing case was removed with `policy.approve_action`.

## Check a signature with another library

A signature is ECDSA over SHA-256 of the decoded `input_b64url`, in DER. With Python's
`cryptography`:

```python
import base64, json
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

b64 = lambda text: base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
samples = json.load(open("samples.json"))
key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b64(samples["public_key_b64url"]))
for case in samples["cases"]:
    signature = case["body"].get("result", {}).get("signature_b64url")
    if signature:
        key.verify(b64(signature), b64(case["request"]["params"]["input_b64url"]), ec.ECDSA(hashes.SHA256()))
        print("ok", case["case"])
```

`verify` raises `InvalidSignature` when a signature doesn't match.

## Verify or regenerate

```sh
cargo test --locked -p credentials-module --features credentials-core/test-support \
  --bin ck-claustrum approver_key_pins_producer_samples
```

Set `CK_EMIT_SECRET_VECTORS=1` for the same command to write `samples.json` and `SHA256SUMS`
again. `SHA256SUMS` covers this file and `samples.json`.
