# Program places in `secret.list`

[`program-place-list-v1.json`](program-place-list-v1.json) records the current
reply. `programs` is present on every `agent_api_key` row in `secrets` and
`program_secrets`, as `[]` if the key has no place on this computer. The member
is absent on all other kinds, such as the site login in the sample.

The row's `file`, `size`, and `sha256` describe the confirmed file. The optional
`found` object has those same fields for the current file, and appears only
with `state: "changed"`. `missing` and `refused` carry a `reason`; `ok` has
neither `reason` nor `found`.

Regenerate the sample with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-core \
  --features test-support --lib program_place_list_sample_contains_all_states
```
