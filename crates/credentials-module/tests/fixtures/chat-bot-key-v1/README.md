# Chat bot key samples

`desktop.json` records the `connect.describe` reply for the three providers
(`login.providers` doesn't have them), one successful create and one wrong-form refusal per
provider, the resulting `connectors.list` rows, and the scoped read as
`reserved:wernicke` with a `chat-bot` read declaration. `phone.json` records a
successful sealed `key.deposit` by a paired phone.
`desktop-take-back.json` and `phone-take-back.json` record `key.take_back`
success and the refusal when the same caller repeats it.

The tests use synthetic tokens with no service accounts behind them. The scoped
reply's byte array shows the canonical JSON payload with placeholder token values;
the test checks the actual bytes before making that substitution. Incarnations and
the phone's randomized sealed bytes are replaced with placeholders. Inventory
timestamps are omitted. No pasted token is recorded.

From the repository root, regenerate the samples and checksums with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --features test-support --lib chat_bot_key_samples_pin_forms_refusals_and_canonical_scoped_payload
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --features test-support --lib chat_bot_key_phone_deposit_is_create_only_and_pins_the_reply
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --features test-support --lib key_take_back_desktop_only_deletes_new_bot_keys_at_the_saved_incarnation
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --features test-support --lib key_take_back_phone_receipt_checks_fingerprint_pairing_and_process
(cd crates/credentials-module/tests/fixtures/chat-bot-key-v1 && LC_ALL=C shasum -a 256 README.md *.json > SHA256SUMS)
```
