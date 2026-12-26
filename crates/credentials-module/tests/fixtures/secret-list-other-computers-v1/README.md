# `secret.list` with sudo passwords of other computers (v1)

A sudo password works only on the computer where it was saved. The person's other computers
list it in `programs_elsewhere`, with the computer it belongs to. The rules are in
[the wire contract](../../../../../docs/wire-contract-v1.md#secretlist).

`samples.json` holds the request and two replies of the vault on computer `bbbb…`. This
computer has a secret named `sudo`, and so has computer `aaaa…`:

- `before_the_switch_to_fleet_permissions`: the reply has no `mode`.
- `fleet_permissions`: the reply has `mode: "fleet"`. The catch-up isn't complete yet, and
  the other computer's secret is listed all the same.

What a reader has to know:

- The two secrets named `sudo` are different secrets. Tell them apart by the computer.
- A secret in `programs_elsewhere` can't be used on this computer.
- `other_computers` lists signed permissions and is absent here. A sudo approval stays on
  its own computer. Do not attach a permission from `other_computers` to a password by name,
  even on the same computer. It can refer to an earlier key that had that name.
- `computer` can name a computer that isn't paired any more. Its secrets stay in the list
  until somebody deletes them.
- The phone can't delete another computer's secret yet.

`<item_id>` and `<incarnation>` stand for ids that the vault draws at random. No file holds
a secret value.

Make `samples.json` again with the vault's code, never by hand:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-core --features test-support \
  --lib the_recorded_lists_with_another_computers_password_are_current
```
