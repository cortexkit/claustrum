# Editing a saved secret

Synthetic recordings for the apps. The edit operations and replies are described
in the [wire contract](../../../../../docs/wire-contract-v1.md#adminsecret_edit-edit-a-saved-secret).
`method` and `params` describe the request. `result` is the response body under
the outer `result` member, even when it contains a classified `error`.
`confirmation` is the request to `operator.confirm`; an absent confirmation means
no question was asked. `refusals.json` records reply bodies from the vault's
formatters. A lost route has no reply (`null` in that file).

* `desktop-scope.json`, `desktop-value.json`, `phone-scope.json`, `phone-value.json`:
  changed edits, question requests, replies, and a replay after the row is gone.
  The phone value sample substitutes `<opaque>` for the fresh encapsulation and
  ciphertext; `deposit-aad.json` pins the underlying framed bytes with zero and
  two reviewed items. Its `fields` array is an unframed, ordered view of the bytes.
* `desktop-login-value.json`: a login that gets a new password. The fields sent empty stay
  as they are; all of them empty is refused.
* `no-change.json`: reordering the same rules leaves the revision unchanged.
* `desktop-row-lost.json`, `desktop-mark-changed.json`, `desktop-scope-gate-changed.json`:
  requests whose state changes after the question but before the yes.
* `list-awaits.json`, `list-behind.json`: projections of `secret.list` rows before,
  during and after a wait or while a peer still lacks an owned version.
* `flow-coverage.json`, `flow-remote-coverage.json`: retained or missing coverage in
  `secret.list` and `secret.flow_install_status`; the remote row's added rule is
  unconfirmed. `flow-signed-row.json` shows the decoded signed row and its binding.
  Local (v1) and forwarded (v2) statement bytes are in the
  [new multi-host corpus](../../../credentials-core/tests/vectors/multi-host/secret-edit-v1/secret-flow-approval-v4.json).
* `sync-items.json`, `sync-continued.json`: plaintext after opening the sync list,
  not signed or encrypted wrappers. An older recipient sees the item without the
  edit metadata. `continued` names the first successor, not a chain.

The recordings use real reply producers with deterministic clocks or substitute
fixed timestamps and incarnations where the rig allocates them. Run the tests
with `CK_EMIT_SECRET_VECTORS=1` to write the files; without it they pin the bytes.
