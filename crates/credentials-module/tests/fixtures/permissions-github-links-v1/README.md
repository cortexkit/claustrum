# GitHub permissions for one bot in one repository

`cases.json` records two independent sequences from the vault. Each starts with
three approvals covering the same repository. The four rows have the same title.

- `before-main` → `revoke-main` → `after-main`: all three extras name the main
  row in `ends_with_row`. The direct local reply reports their IDs in `ended`.
- `before-extra` → `revoke-extra` → `after-extra`: revoking comment deletion
  removes that row alone. The main row and two other extras remain.

Use `service` for the icon. Never infer links from titles or ID syntax. `ended`
reports what else the local transaction removed, not what other computers did.
IDs and times are synthetic. To replay from the workspace root:

```sh
cargo test --locked -p claustrum-daemon --features test-support --lib permissions_github_links_samples_are_pinned
```
