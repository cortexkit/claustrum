# Lines of `ck auth github-app create --json` (v1)

`samples.json` has one entry per outcome: the flags after `create`, the exit code and the
lines on stdout. Every example uses the synthetic Fonso ID `agent_0123456789abcdef`.
The command's own code wrote the lines. The answers of the vault, GitHub and
the browser are synthetic: no App, key or account in here exists. Only the port of the create
link was replaced, by `49152`. `SHA256SUMS` has the hash of the file.

- The last line is `done` (exit 0) or `refused` (another exit code).
- `created.name` is the name that GitHub's form suggested. The person can change it there.
  Only `slug` identifies the bot.
- `open` for `create` has `replaces` only if the new bot takes the place of an earlier one:
  that bot's slug, or `true` if it has no valid slug.
- `notices` is always `null` when the command goes on with a saved App, because the vault
  doesn't say whether that App's destination is registered.
- `installed` and `done` give no permission to write in a repository.

## What a `refused` line means for the bot

The first row that fits counts:

| The run had | State |
| --- | --- |
| the code `github_app_unsaved` | The App exists at GitHub, but not in the vault. `slug` names it if GitHub said it. |
| the code `not_found` | The App was removed from the vault during the run. |
| a `slug` on the `refused` line | The App is saved here. The same command goes on with it and makes no second one. |
| an `open` line for `create` | The App may exist at GitHub. Check there and in the vault first. |
| no line before | This run didn't open GitHub. An App from an earlier run may still exist. |

If the command ends without `done` or `refused`, the outcome isn't known.

## Codes

`message` is the sentence below, followed by one about the state above. Choose your own words
by `code`, and expect that later versions have more codes.

| Code | First sentence of `message` |
| --- | --- |
| `agent_held_elsewhere` | This Fonso lives on another computer. |
| `agent_invalid` | The Fonso's ID isn't valid. |
| `agent_residence_unknown` | It isn't known yet where this Fonso lives. |
| `approval_declined` | The check that it's you was declined. |
| `approval_stale` | The check that it's you no longer counts. |
| `approval_unavailable` | The check that it's you couldn't be made. |
| `audit_write_failed` | The vault couldn't record the change. |
| `bot_user_unavailable` | GitHub didn't confirm the bot's account. |
| `caller_forbidden` | Agents and Projects refused the vault's request. |
| `create_not_finished` | GitHub didn't send back a usable answer. |
| `fleet_unnamed` | This computer has no shared list of Fonsos and projects yet. |
| `github_app_agent_exists` | The vault already has the key of a bot for this Fonso. |
| `github_app_code_invalid` | GitHub didn't accept the code for the new bot. |
| `github_app_conversion_unknown` | The answer about the new bot was lost or unclear. |
| `github_app_failed` | The bot couldn't be finished. |
| `github_app_inactive` | The bot is switched off in the vault. |
| `github_app_install_mismatch` | GitHub reported a different bot. |
| `github_app_unsaved` | The vault couldn't save the bot. |
| `github_identity_conflict` | This Fonso already has another GitHub identity. |
| `gone` | There is no active Fonso with this ID. |
| `identity_replace_unsupported` | Agents and Projects on this computer can't replace a bot yet. |
| `identity_unavailable` | Agents and Projects couldn't look up or update this Fonso. |
| `install_not_finished` | GitHub didn't confirm the installation in time. |
| `invalid_params` | The request isn't valid. |
| `invalid_state` | The Fonso is moving to another computer. |
| `machine_id_missing` | This computer has no ID from CortexKit yet. |
| `multiple_installations` | The bot is installed more than once at GitHub. |
| `not_found` | The vault no longer has this bot. |
| `policy_unavailable` | The vault couldn't read its rules for bots. |
| `relay_app_mismatch` | The place for this bot's notices belongs to another bot. |
| `relay_registration_failed` | GitHub's notices don't reach this bot. |
| `relay_reply_invalid` | The service for GitHub's notices gave no usable answer. |
| `relay_request_refused` | The service for GitHub's notices refused the request. |
| `relay_slot_expired` | The place for this bot's notices ran out. |
| `relay_slot_limit` | This account has no room for the notices of another bot. |
| `relay_unavailable` | A service that the vault needs didn't answer. |
| `relay_unavailable_for_account` | This account can't use the service for GitHub's notices. |
| `vault_unavailable` | The vault didn't answer or can't work right now. |

## Regenerate

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-cli --lib github_bot_create_json_v1_pins_the_lines_of_every_outcome
```

`github_bot_create_json_streams_from_the_real_command_and_resumes_after_a_lost_reply` in
`cli_admin.rs` checks three of the samples against the real `ck-auth` program.
