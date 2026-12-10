# Desktop recovery file choice, v1

Each JSON file is a sequence of exchanges on the admitted desktop route. An
exchange has a `request` and a `response` containing the route frame bodies.
When a computer's check occurs, `operator_confirm` contains the supervisor
request and its stand-in reply, which has either a `response` or an `error` body.

| Sample | Exchange |
|---|---|
| `create-password` | Prepare, make a password file with `create_request_id`, confirm, read status. |
| `create-passkey` | Prepare, prepare a passkey with `create_request_id`, seal, confirm, read status. |
| `password_rejected` | Password shorter than 12 scalar values. |
| `request_unknown` | Password file request for a create id expired by advancing the test clock. |
| `kept-password` | Make a password file for the kept key, with its own check. |
| `kept-passkey` | Prepare and seal a passkey file for the kept key, with its own check at seal. |
| `key_words` | Show the kept key's words, with its own check. |
| `recovery_busy` | Refuse a password file while the password derivation permit is held, before any check. |
| `operator_declined` | The supervisor returns `operator_declined`; the vault answers `approval_declined`. |
| `file_limit_reached` | Refuse a ninth file on an open create request. |

These are synthetic samples, not runnable requests. The drift test drives the
handlers and checks the live ids, words, decoded files and audit times first.
It then substitutes 32-digit hex ids ending in `01` (create request), `02`
(passkey request) and `03` (prepared key), including the matching key prefix in
suggested names. The kept-key id is not replaced. It substitutes zero bytes for
the random PRF input, `<prepared-recovery-words>` for the random new phrase, and
`<sealed-password-file>` or `<sealed-passkey-file>` for the random file bytes.
The recorded open, keep, file and expiry times are `1800000000000`,
`1800000000001`, `1800000000002`, and `1800000600000`, respectively.

`kept-password-vector.ckrec` is a separate byte-exact password file for the
synthetic kept key (32 bytes of decimal `42`). It uses the password
`fixture-password`, a salt of 16 bytes of decimal `17` and a nonce of 24 bytes
of decimal `23`. The test opens the vector and checks that its decoded key id
is `34113bfccacd07804a40390223604c55` before comparing bytes and digests.

Run `sha256sum -c SHA256SUMS` from this directory to verify the bytes. To
regenerate intentionally, set `CK_EMIT_RECOVERY_FILE_CHOICE_FIXTURES` to an
absolute output directory and run from the repository root:

```sh
cargo test --locked -p credentials-module --features test-support --bin ck-claustrum desktop_recovery_file_choice_samples_match_the_handlers
```
