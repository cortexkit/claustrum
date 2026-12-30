# GitHub bot relay retry JSON samples, v1

These samples show success and representative refusals for `relay-retry --json`.
The command's recording test emits them using synthetic IDs. Each `lines` array
contains the single line written to stdout; the exit code is the same as without
`--json`. `SHA256SUMS` pins the bytes of `samples.json`.

| Code | Meaning |
| --- | --- |
| `github_app_no_relay` | This bot has no place for its notices. |
| `github_app_rotation_pending` | The bot's webhook secret is still being changed. |
