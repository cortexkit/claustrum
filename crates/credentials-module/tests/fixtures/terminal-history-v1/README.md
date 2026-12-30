# Vault terminal permission history, v1

The vault recorded these calls to an Approvals stand-in using its ordinary outbound
connection. The terminal operations use the vault's authenticated `admin.op` route
against a synthetic vault; nothing here is a customer permission or credential.
Each file contains the vault route identity, the request, and the stand-in's reply.

- `given-relaxed.json`: a grant when `terminal_widening` is `allowed`.
- `given-verified.json`: a grant the vault checked on this computer.
- `removed-unverified.json`: a credential grant revoked without a check.
- `removed-overflow.json`: revoking an enrolled plugin ends 66 permissions; the report
  includes the first 64 rows from the permissions list and `more: 2`.

The rows are those of the permissions list, except that `scope_label` names the credential
or group in place of "this credential", because the text stands alone in the history.

The vault has no terminal operation that gives a secret grant and replaces a narrower
one; the examples do not invent an operation or record an answer to an Approvals card.

Regenerate with `CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --lib
terminal_history_records_the_production_sender_samples`. `SHA256SUMS` pins the recorded
files. Ids for presses and wall-clock times are live in the recording; replay checks
allow a fresh run to choose different ids and times.
