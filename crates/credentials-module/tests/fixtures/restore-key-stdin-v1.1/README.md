# Recovery words for a running vault (v1.1)

Call `ck-claustrum restore-key --stdin` with no other arguments. Set
`SUBC_CONNECTION_FILE` to the intended running service's connection file; if it
is missing or empty, the helper refuses without reading stdin. Write the 24
English recovery words on one UTF-8 line over a private pipe, then close it.
The final LF or CRLF is optional. At most 4,096 bytes including the ending.
Preserve word boundaries: case and whitespace between words do not matter.
Do not pass words in arguments, environment variables, files or diagnostics.
The helper neither prompts at a terminal nor opens the vault store.

Wait up to 60 seconds. Read at most 4,096 bytes of stdout. Success is exactly
one JSON object with `result` equal to `accepted` and exit 0. Exit 2 means a
wrong invocation, never a bad key. For exit 1 and `result: "refused"`, read `code`:

| Code | Caller action |
|---|---|
| `recovery_key_wrong` | These words did not decode. At a terminal ask again, at most three attempts in all. |
| `needs_sign_in` | Sign in to the CortexKit account first. Stop. |
| `vault_locked` | Unlock this computer's vault first. Stop. |
| `recovery_not_set_up` | The account service confirmed no recovery key is set up. Stop; do not offer to replace it. |
| `recovery_unreachable` | Cannot reach the service to check the key. Stop and try later. |
| `recovery_unavailable` | Cannot establish the answer for another reason. Stop; use the same general advice for unknown codes. |
| `recovery_other_key` | A valid key, but not the one for these backups. Keep it. If present, `needs_key_id` names the required key. |
| `recovery_uses_old_code` | These backups open with the old recovery code. |
| `recovery_incomplete` | The recovery copy of this account lacks a key. Other words do not help. |

A v1 reader treats the three new codes as unknown and stops with general
advice. No unexpected output, missing reply, malformed reply, timeout or
future code proves success. Do not print failure output verbatim to the person.
The helper returns no handle and neither imports data nor selects a backup.
For `ck restore --continue`, submit the words before `restore.resume`. Neither
`--device` nor `--run` belongs on this call.

`cases.json` pins the exact stdout including the newline and the exit status.
The cases are synthetic; their output is produced by the command's writer from
handler results and contains no recovery words or key bytes. Regenerate on Linux:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon \
  --features credentials-core/test-support --lib restore_key_stdin_v1_1_recordings
```
