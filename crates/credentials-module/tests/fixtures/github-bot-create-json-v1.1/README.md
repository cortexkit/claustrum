# GitHub bot create JSON samples, v1.1

- `samples.json` adds `--continue` runs that finish a pending or installed App.
- It shows `not_found` when no App is saved or the saved slug doesn't match,
  and `invalid_params` when `--continue` is combined with `--org`.
- The [v1 samples](../github-bot-create-json-v1/README.md) still apply unchanged.

The command's recording test emits these samples using synthetic IDs.
`SHA256SUMS` pins the bytes of `samples.json`.
