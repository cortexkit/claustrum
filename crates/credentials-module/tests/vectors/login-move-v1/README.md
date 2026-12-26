# login-move-v1

A sign-in that moves from one of a person's computers to another, as the vaults, the
desktop app and the other computers see it. The rules are in `docs/wire-contract-v1.md`,
"Moving a login to another computer".

`vectors.json` is written by the real handlers of two vaults:

| Member | What it is |
|---|---|
| `calls` | The three calls between the vaults, each with its `params` and the `result` of its reply. |
| `sealed_login` | The HPKE `info` and the plaintext of a `federation.login_move_take`. The tokens are made up. |
| `operator_op` | `operator.op` requests and their `result`, with the safety level Careful, at which the vault asks the person first. `question` is the text of `operator.confirm`, where the vault asked. |
| `connectors_list_row` | A `connectors.list` row of a sign-in on its way. |
| `published_login_row` | The row of the moved sign-in in the new home's list, before sealing. |

Values that differ from run to run are replaced: ids by numbers in the order they appear,
times by `1800000000000`, sealed bytes by `<base64>` and key ids by `<key id>`. Equal ids
stay equal within the file.

Regenerate it on Linux with this command. It writes `vectors.json` in place, so a build
server has to send that file back:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --features test-support --lib login_move_samples_match_the_recorded_file
```
