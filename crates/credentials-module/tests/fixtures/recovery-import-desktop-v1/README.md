# Desktop recovery-key import samples (v1)

Each pair contains a JSON `recovery.key_import` request body and the reply
captured by dispatching it through the real vault handler. There are no frame
headers or trailing newlines. `operator_carrier_required.reply.json` is a
classless route `Error` from an unstamped route. All other replies are
`Response` bodies on a route stamped `operator_app: alfonso-desktop`.

| Case | Vault or supervisor setup |
|---|---|
| `words-joining`, `passkey-file`, `password-file` | No key is kept; the supervisor confirms. |
| `words-replace`, `words-unreadable` | A different key is kept; the confirmed row is readable or unreadable, respectively. The supervisor confirms. |
| `already-kept` | Resend `words-joining` after that import succeeds. No confirmation, audit entry, or wrap rewrite. |
| `invalid_params`, `not_found`, `operator_carrier_required` | No source, a forbidden `enrollment_token` member on a stamped route, and the same missing-source request on an unstamped route, respectively. |
| `recovery_change_unfinished`, `recovery_busy` | A pending row exists, or the real password-file KDF permit is already held, respectively. |
| `recovery_file_invalid.truncated` | A truncated password file. |
| `recovery_file_invalid.not-a-recovery-file` | A plain-text file submitted as a password file. |
| `recovery_input_invalid.bad-words`, `.bad-password`, `.bad-prf` | Invalid phrase, wrong password for the valid file, or wrong PRF output for the valid file. |
| `recovery_key_mismatch` | Valid words with an unrelated expected id. |
| `approval_declined`, `approval_unavailable`, `store_error` | The stand-in supervisor replies with `operator_declined` (`person`), `operator_presence_unavailable` (`no_presence`), or `operator_request_not_permitted`. |
| `recovery_key_changed` | A different key is confirmed while the import's approval is outstanding. |

All secret inputs are **public, fixed test values**. Never use them for a real
vault. The valid words and their id are from the committed
[recovery-key-v1 vector](../../../../credentials-core/tests/vectors/recovery-key-v1/vectors.json).
The well-formed password files use that vector's complete `outputs.export_file_hex`
as unpadded base64url and its password `  public cúre fixture  ` (two spaces on
each side). The passkey-file requests use `outputs.file_hex` and
`inputs.prf_output_hex` from the committed
[recovery-passkey-v1 vector](../../../../credentials-core/tests/vectors/recovery-passkey-v1/vectors.json).
The bad-PRF request uses that vector's `wrong_prf_output` case. See the request
bodies for the exact wire encodings.

The test checks `kept_at_ms` against the live keep audit row and
`vault_opened_at_ms` against the live store's open time before substituting
`1800000000001` and `1800000000000`, respectively. No other fields are replaced.
The success cases simulate a peer reporting the expected id, so
`fleet_recovery_key_id` and `recovery_key_id` agree after import.

Verify the digests with `sha256sum -c SHA256SUMS` from this directory. The test
captures and compares the sample bytes and the digest list on normal runs. To
regenerate intentionally, run from the repository root:

```sh
CK_EMIT_RECOVERY_IMPORT_FIXTURES=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum desktop_recovery_import_samples_match_the_handler
```
