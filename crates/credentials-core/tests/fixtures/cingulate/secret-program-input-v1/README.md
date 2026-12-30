# A program with a saved password

All names and keys are invented. The [phone contract](../../docs/contracts/consent-phone-v2.md#a-program-with-a-saved-password-0970)
describes the statements, what to show, and how to answer.

- `statements.json`: both statement versions, their exact base64url bytes and
  their finished argument lines. The fleet examples show a resolved path and a
  path without a resolved file; the home example uses a Windows path. No
  arguments is different from one empty argument.
- `refusals.json`: what the statement reader and the filing handler refuse.
- `routes.json`: the paired phone, paired Desktop and this computer's Desktop
  list and get the same card with or without `secret-program-input`. The app
  without it can decline but can't allow. The paired devices sign the envelope;
  this computer's Desktop confirms with its vault and sends the choice alone.
  The requester reads the answer from Approvals. History gives the paths and
  argument lines but not the checksum or the password.

Regenerate from a scratch store through the real handler, or add `-- --check`
to compare the recorded bytes and `SHA256SUMS`:

```sh
cargo run -p cingulate-vectors --example generate_secret_program_input_vectors --locked
```
