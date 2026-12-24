# Credential Vault

The Credential Vault (module id `claustrum`) keeps your logins, API keys, browser sessions and signing keys encrypted on your computer, and gives each CortexKit module only the credentials you allow it to use. It signs in to providers for you, keeps those logins fresh, records every change in a tamper-evident log, and asks your permission before a Fonso (your long-lived AI partner) can use a secret. You answer in the Alfonso app on this computer or on a paired phone.

## What it does

- **Holds your credentials.** Logins, API keys, connection strings, cookies and other secrets live in one encrypted store, not in each tool's files.
- **Keeps logins working.** Only the vault refreshes OAuth tokens, and refresh tokens never leave it, so two tools can't race each other into a provider revoking the login.
- **Gives each module only what you allow.** A module or plugin can use a credential only if a grant covers it, and each grant allows one action, such as reading a token or signing.
- **Lets Fonsos use secrets without seeing them.** After you approve, the vault puts the password or API key into the Fonso's request.
- **Shares with your paired computers.** Logins are shared without the refresh token leaving the vault that holds the login. Saved keys and secrets are copied, encrypted, to the paired computers you share with.

Modules that use it:

- **Model Runner** calls models with your logins and keys; **AI Model Routing** sees their names, plans and state, never values; **Usage Limits** receives quota readings the vault vouches for.
- **Third-Party Harnesses** sign-in plugins let OpenCode, Pi and Claude Code use your model logins.
- **Agent Foundational Toolkit**, **Browser and Computer Use** and **Automations** use Fonso secrets you approved; **Service Connections** uses GitHub App keys.
- **Context and Memory Manager** and **Agents and Projects** sign and seal shared records with vault keys.
- **Connected Devices** pairs your computers and carries approvals; **Approvals** shows the vault's approval cards.

## How to use it

**Install.** Run `ck upgrade`, then `ck setup claustrum`. Setup creates the master key and finds out by itself where this computer keeps it safe; if it was interrupted first, run `ck auth bootstrap`. Check with `ck auth status`.

**Sign in to a provider.** Run `ck auth login` and pick a provider. The vault makes its own login, separate from any other tool's. Give a second account a label:

```sh
ck auth login --provider anthropic --id oauth:anthropic:work
```

**Store an API key or other secret.** Run `ck auth put`, pick the kind, name it, and paste the value at the hidden prompt, which keeps it out of shell history.

**Connect a plugin.** A plugin running outside CortexKit, such as a sign-in plugin for OpenCode or Pi, asks to enroll. Approve it with `ck auth enroll approve`, or request approval in the desktop app and confirm on your approving device.

**Give a module access.** Run `ck auth grant` with the module, the credential or category, and the action. An API key you pick in a module's settings is granted to it when you approve the setting.

**Fix a login.** Sign in again on the same id; modules keep working without new setup:

```sh
ck auth login --provider anthropic --id oauth:anthropic --replace
```

**Stop using a credential.** `ck auth logout --id <id>` stops serving it and keeps its history; `ck auth reactivate --id <id>` or signing in again brings it back. `ck auth remove --id <id>` deletes it for good.

**Turn off access for your devices.** Your phone, the Alfonso app and your paired computers can use the vault from the start. Turn off what you don't want:

- `ck auth secret phone-gate off`: your phone can't approve requests or save secrets, and the Alfonso app on your other computers can't approve requests.
- `ck auth secret desktop-confirm off`: the Alfonso app on this computer can't approve requests.
- `ck auth federation mapping off`: your paired computers and your phone can't use this vault. Saved keys and secrets that were already copied stay where they are.

What you turn off stays off, also after an update. Run the same command with `on` to turn it back on.

## Features

- **Built-in sign-in** for Anthropic, OpenAI, xAI, Google, GitHub Copilot and more, plus many API-key and web-search providers, checking keys where the provider allows.
- **Where the master key is.** One key locks everything in the vault. It never lies on your disk in plain text. `ck auth key status` shows where it is.
  - macOS: in your login Keychain. In a desktop session, a locked keychain shows the system unlock prompt.
  - Windows: in Credential Manager, protected by Windows' own per-user encryption. With a roaming domain profile the key roams too.
  - Linux with a desktop: in your keyring (Secret Service: GNOME Keyring or KWallet). It opens when you sign in at the desktop.
  - Linux server, newer systems (Ubuntu 26.04, Debian 13, Fedora 41 or newer): in a file that the system encrypted for this computer and your account. It opens by itself after a restart.
  - Linux server, older systems: the vault needs a password that you choose, because the system can't encrypt the key for your account. After each restart of the computer the vault is locked until you run `ck auth unlock` once. The password is stored nowhere; if you forget it, only your recovery key helps. Run `loginctl enable-linger` once, or the vault asks again after you log out.
- **Process hardening** on all three systems blocks the usual ways another program running as you could attach to the vault and read its memory. An administrator account can still get past it.
- **Desktop app vault actions** (asking for plugin and access approvals, signing out or removing a credential) work on macOS today. On Linux and Windows, use `ck auth`.
- **Linux without a screen:** "Verify it's you" asks for your account's password in the terminal where you run `ck auth`. The `polkit` package must be installed and the account needs a password.
- **Supported systems:** Apple Silicon Macs, and Linux and Windows on x64 and ARM64. Intel Macs aren't supported.

## Security

**What it stores, and where.** The store lives in `~/.local/share/cortexkit/claustrum/` on macOS and Linux, and in `%LOCALAPPDATA%\cortexkit\claustrum\` on Windows. Each record is encrypted on its own and bound to its name and version, so it can't be moved or swapped. The master key is never in that folder, and the backups that CortexKit makes don't contain it. On a Linux server the encrypted key is in the folder beside it, `~/.local/share/cortexkit/claustrum-key/`. A copy of your home folder can't be opened on another computer. A copy of the whole disk can't either, if the computer has a security chip (TPM); without one, encrypt the disk.

**What it can reach.** The sign-in and token addresses of the providers it supports and, for sharing, your paired computers through Connected Devices.

**Who gets what.** Modules and plugins get only what a grant allows, and no grant implies another. Signing and encryption keys never leave the vault; modules ask it to sign or open instead. A refusal looks the same whether a credential doesn't exist or isn't granted, so it never reveals what you store. Changes need the master key, which `ck auth` uses for you, or your approval.

**Approvals.** Fonso secrets are released only after you approve, in the Alfonso app on this computer or on a paired phone. Both ask you to verify it's you. New plugins and added access for a module or plugin also need your approval, at the terminal, in the Alfonso app or on your phone.

**Approval key.** On a computer without a keyring or Windows Hello, the vault keeps the Alfonso app's approval key. Such a key is weaker than one in a security chip: the vault keeps it in software, so a program that runs as you and can open the vault could copy it.

**Audit log.** Every change is recorded in a tamper-evident log: an edited, reordered or inserted entry fails `ck auth verify-audit`.

**What your paired computers get.** For a shared login, a paired computer gets only short-lived access tokens; the refresh token stays in the vault that holds the login. Saved API keys, cookies, connection strings and Fonso secrets are copied, encrypted, to the paired computers you share with, and stay in sync. Signing keys and sudo passwords are never copied this way. You can stop this:

- For everything on this computer: set [`login_sharing`](#login_sharing) to `false`.
- For saved keys and secrets only: set [`secrets_sync`](#secrets_sync) to `false`. Copies that already exist stay.
- For one key or secret: mark it "this computer only", with `ck auth this-computer-only --id <id>`, or `ck auth secret this-computer-only --name <name>` for a Fonso secret. This deletes it from your other computers.
- For one computer: turn off sharing the vault with it in Connected Devices.

**Known limits:**

- Any program running as you can ask the OS key store for the master key, read a plugin's token file, or run `ck auth`. The vault makes this detectable and revocable, not impossible.
- Deleting the newest audit entries leaves a shorter log that still verifies.
- Claude sign-ins end. `ck auth login` asks Anthropic for a sign-in that lasts a year. If Anthropic grants one, the vault can't extend it, so you sign in again before it ends; `ck auth list` shows the date. If Anthropic doesn't grant one, the vault says so and renews the login itself, but Anthropic can still end it after about a month.
- Some MCP servers give no way to renew a sign-in. The vault keeps such a login until its token ends, and then asks you to sign in again.
- Some providers, Anthropic among them, end the whole login when another tool uses the same refresh token. Sign in with `ck auth login` rather than sharing a login with another tool.
- Restoring a backup needs the original master key, carried over separately, and brings back access you revoked since. Never run a restored copy next to the live vault: both refresh the same logins and can get them revoked. Other backup tools, such as Time Machine, also copy the data folder unless you exclude it.

## Settings

Settings live in `claustrum.jsonc` in the CortexKit config folder (`~/.config/cortexkit/` on macOS and Linux, your roaming `APPDATA` folder on Windows) and apply without a restart. If you've locked CortexKit's configuration with `ck config stamp`, an edit is only a proposal: review it with `ck config plan`, then `ck config apply <digest>`, and approve it in the desktop app or on your phone (a small change may need only your computer's own prompt).

### `/login_sharing`

Shares this computer's logins with your paired computers, and accepts the logins they share. Default: `true`. Set it to `false` to keep this computer's vault separate:

```jsonc
{ "login_sharing": false }
```

Turning it off also removes the shared copies this computer received; access you granted by hand stays. Turning it on again restores sharing. An invalid value never turns sharing on.

### `/secrets_sync`

Syncs saved keys and secrets between your paired computers. Default: `true`. Set it to `false` to pause updates without deleting existing copies or turning off login sharing:

```jsonc
{ "secrets_sync": false }
```

You can set it for all your paired computers; a value in this computer's file wins here.

## Commands

The vault's commands are `ck auth <verb>`; `ck auth help <verb>` shows each one's flags.

| Command | What it does | Example |
|---|---|---|
| `login` | Sign in to a provider, or replace a login or API key | `ck auth login --provider openai` |
| `logout` | Stop serving a credential, reversibly | `ck auth logout --id oauth:xai` |
| `unlock` | Open a vault with its password after a restart (Linux) | `ck auth unlock` |
| `key password` | Set or change the vault's password (Linux) | `ck auth key password` |
| `status` | Vault health and every credential, without secrets | `ck auth status` |
| `list` | Every credential with its state and version | `ck auth list --json` |
| `put` | Store a key, connection string, cookie or secret; replace a key in place with `--replace` | `ck auth put` |
| `grants` | List the access you granted | `ck auth grants` |
| `grant` | Let a module or plugin use a credential or category | `ck auth grant --principal enrolled:<name> --selector-kind category --selector llm-provider --operation read` |
| `revoke-grant` | Remove one grant, given the same flags | `ck auth revoke-grant --principal enrolled:<name> --selector-kind category --selector llm-provider --operation read` |
| `enroll` | List, approve, deny or revoke plugins | `ck auth enroll approve --request-id <id> --grant-requested` |
| `remote list` | Logins this vault uses from another computer | `ck auth remote list` |
| `transfer` | Send a static key to a paired computer, or accept one | `ck auth transfer send --id apikey:groq --to <member>` |
| `secret` | Manage Fonso secrets and their grants | `ck auth secret list` |
| `key status` | Where the vault keeps its master key, and whether it can be read now | `ck auth key status` |
| `recover` | Open a vault folder that came from another computer with your recovery key | `ck auth recover --data-dir <folder>` |
| `events` | Why a credential stopped working | `ck auth events --limit 50` |
| `verify-audit` | Check the audit chain; add `--store` to also run SQLite `quick_check` on the same live snapshot | `ck auth verify-audit [--store]` |

## Troubleshooting

**Health.** `ck auth status` and the vault's health line show one of:

- `ok`: the store is readable and every credential is working or signed out on purpose.
- `degraded` with "Locked": the vault waits for its password. Run `ck auth unlock`.
- `degraded`: still serving, but a credential needs signing in again or can't be read, or a login couldn't be renewed for more than a day, or the hub that shares logins has been unreachable for over a minute (`bus_unreachable (hub)`), or the vault could not read the permission removals made while it was off (`permission_removals_unread`). In the last case, permissions given on an approval card wait until it can; check that the Message Bus module runs.
- `failing`: the store can't be read, another vault process took over, or the health check stalled. Check the disk and restart the module.

**`ck doctor`** checks that the vault's program is installed and that it runs healthy. When logins need signing in again, it names up to three of them and ends with the `ck auth login … --replace` command to run. Fill in any `<provider>` or `<id>` from `ck auth list`. Credentials it says can't be read must be added again.

**Common problems:**

- *A login keeps needing sign-in.* `ck auth events` shows why. If a module reported a refusal but the vault's own refreshes were fine, try `ck auth reactivate --id <id>`; if it fails again soon, sign in again with `--replace`.
- *"Locked. Enter the vault's password with `ck auth unlock`."* The computer was restarted. Run the command there once. Modules and Fonsos that need the vault wait until then and go on by themselves.
- *The master key can't be found (exit code 4).* `ck auth key status` shows where the key should be and why it can't be read. On a Mac, unlock your login keychain. On Windows, sign in as the vault's owner. On a Linux desktop, sign in at the computer itself: a login over SSH doesn't open the keyring. After a new installation of the system, get the vault back with your recovery key: `ck auth recover --data-dir ~/.local/share/cortexkit/claustrum`. Never create a new master key: the store can't be read without the original.
- *A plugin can't see a credential.* Check `ck auth enroll list` and `ck auth grants`. A category grant reaches only credentials in that category.
- *Shared logins don't appear on another computer.* Both computers need Connected Devices, must be paired, and must have `/login_sharing` on. Member mapping must be on too; it is, unless you ran `ck auth federation mapping off`. Check `ck auth remote list` there.
- *The audit check fails.* A message about no key slot means the wrong key or vault, not tampering.
