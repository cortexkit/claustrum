# Credential Vault

You sign in to your AI providers, GitHub and other services once, and CortexKit keeps those logins working. The Credential Vault stores them, together with your API keys and passwords, encrypted on your computer. Each part of CortexKit gets only what you allow. Before a Fonso (your long-lived AI partner) can use a password or key of yours, the vault asks you, in the Alfonso app on this computer or on a paired phone.

You use it with `ck auth` commands. Run them in a terminal on the computer where CortexKit runs.

## What it does

- **Holds your credentials.** Logins, API keys, connection strings, cookies and other secrets live in one encrypted store, not in each tool's files.
- **Keeps logins working.** Most logins must be renewed every few hours. Many providers end the whole login if two programs try that at the same time. So only the vault renews them, and it never hands out what is needed for it.
- **Gives each module only what you allow.** A module or plugin can use a credential only if you gave it that permission, and each permission allows one action, such as reading or signing. The commands call a permission a "grant".
- **Lets Fonsos use secrets without seeing them.** After you approve, the vault puts the password or API key into the Fonso's request.
- **Shares with your paired computers.** By default, your other computers can borrow access to sign-ins for AI models and connected services. The sign-ins stay where you made them. The vault sends encrypted copies of saved keys and secrets to the computers you share with.

Modules that use it:

- **Model Runner** calls models with your logins and keys; **AI Model Routing** sees their names, plans and state, never values; **Usage Limits** receives quota readings the vault vouches for.
- **Third-Party Harnesses** sign-in plugins let OpenCode, Pi and Claude Code use your model logins.
- **Agent Foundational Toolkit**, **Browser and Computer Use** and **Automations** use Fonso secrets you approved; **Service Connections** uses GitHub App keys.
- **Context and Memory Manager** and **Fonsos and Projects** sign and seal shared records with vault keys.
- **Connected Devices** pairs your computers and carries approvals; **Approvals** shows the vault's approval cards.

## How to use it

**Install.** The vault comes with CortexKit: `ck setup` installs it. To add it later, run `ck upgrade`, then `ck setup claustrum`. Setup creates the key that locks the vault (the master key) and finds out by itself where this computer keeps it safe; if it was interrupted first, run `ck auth bootstrap`. Check with `ck auth status`.

**Sign in to a provider.** Run `ck auth login` and pick a provider. The vault makes its own login, separate from any other tool's. Give a second account a label:

```sh
ck auth login --provider anthropic --id oauth:anthropic:work
```

**Store an API key or other secret.** Run `ck auth put`, pick the kind, name it, and paste the value at the hidden prompt, which keeps it out of shell history.

A service key you save for a Fonso with `ck auth secret put` must have at least 16 characters.

The key's service may answer on another port or have only an IP address, as in many home and company networks: `--host nas.home.example:8443`, `--host 192.0.2.10` or `--host '[2001:db8::1]:8443'`. It must use `https` with a certificate this computer trusts. If a private authority issued the certificate, install that authority on the computer first. A service on this computer itself can't have a saved key.

**Edit a saved key or site login.** Change its websites or replace its value without deleting it. A new value keeps existing permissions, including for automations. Adding a website doesn't give an existing permission access to it; removing one ends access there. The vault asks you to verify it's you before it makes a change. If the key syncs, Fonsos on other computers may have to ask again. When the vault can't verify the key's history after syncing, it warns that they have to ask again here too. See [Edit a saved key or login](../operator-runbook.md#edit-a-saved-key-or-login) for the `ck auth secret edit` options.

**Connect a plugin.** A plugin running outside CortexKit, such as a sign-in plugin for OpenCode or Pi, asks for access. The request shows up in the Alfonso app, where you approve it. In the terminal, list the waiting requests, and approve one with its id:

```sh
ck auth enroll list
ck auth enroll approve --request-id <id> --grant-requested
```

`--grant-requested` also gives the plugin the permissions it asked for.

**Give a plugin more access.** You rarely need this: CortexKit's own modules have the permissions they need, and an API key you pick in a module's settings is allowed when you approve the setting. By hand, name the plugin (`ck auth enroll list` shows it), what it may use and what it may do. This lets a plugin use all your AI model logins:

```sh
ck auth grant --principal enrolled:<name> --selector-kind category --selector llm-provider --operation read
```

`ck auth grants` lists what you allowed, and `ck auth revoke-grant` with the same options takes it back.

**Fix a login.** Sign in again on the same id; modules keep working without new setup:

```sh
ck auth login --provider anthropic --id oauth:anthropic --replace
```

**Move a sign-in.** Sharing makes the sign-in appear on your other computers. They still need to reach the computer that holds it to get a new access token. Moving changes which computer holds it. For example, before sending your laptop for repair, you can move its sign-ins to your desktop:

```sh
ck auth move --all --to "Mac Studio"
```

Use the destination name from Connected Devices. To move one sign-in, replace `--all` with `--id <id>`. Both computers must be on, paired and sharing sign-ins with each other. Wait until the move ends before editing the plan or clearing a problem. To move the sign-ins back, run the command on the desktop with the laptop as the destination.

Only the computer that holds a sign-in renews it. A sign-in that can't be renewed, such as a one-year Claude token, moves with its end date. If it has already ended, sign in again first.

**Stop using a credential.** `ck auth logout --id <id>` stops serving it and keeps its history; `ck auth reactivate --id <id>` or signing in again brings it back, but a change made on another computer doesn't. `ck auth remove --id <id>` deletes it for good.

**Make a recovery key.** It opens the vault if its own key or password is lost. Run `ck auth recovery-key create` once, and write the words and the Key ID on paper. Use the same key on all your computers: then one paper opens them all. If your other computers have a key already, `ck auth status` shows its ID. With the vault running, run `ck auth recovery-key import --from-other-computer` and verify it's you here when asked. After the request is filed, allow it from a device the giving computer trusts. Check `ck auth status` for progress.

To use the words on paper instead:

1. Stop the vault: `ck module stop claustrum`.
2. Run `ck auth recovery-key import --expect-id <Key ID>` and enter the words from the paper.
3. Start the vault: `ck module start claustrum`.

If you make a second key instead, you have two papers, and each opens only its own computer. After `ck auth recovery-key create --replace`, your other computers still have the earlier key. Give them the new one with the same three steps, and add `--replace` to the import.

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
  - Linux server, newer systems (Ubuntu 26.04, Debian 13, Fedora 41 or newer): in a file that the system encrypted for this computer and your account. It opens by itself after a restart. Make a recovery key all the same (`ck auth recovery-key create`): a new installation can't open the file, and on some systems an update of the computer's firmware or of Secure Boot ends it, too.
  - Linux server, older systems: the vault needs a password that you choose, because the system can't encrypt the key for your account. After each restart of the computer the vault is locked until you run `ck auth unlock` once. The password is stored nowhere; if you forget it, only your recovery key helps. A vault that you never used can start again without one: stop it and run `ck auth bootstrap --password-stdin --replace-empty < password.txt`. Run `loginctl enable-linger` once, or the vault asks again after you log out.
- **Protection while it runs.** On all three systems, other programs can't easily read the vault's memory. This doesn't stop everything: an administrator can get past it, and see [Known limits](#security) for what a program that runs as you can do.
- **Vault actions in the Alfonso app** (asking for plugin and access approvals, signing out or removing a credential) work on macOS today. On Linux and Windows, use `ck auth`.
- **Linux without a screen:** "Verify it's you" asks for your account's password in the terminal where you run `ck auth`. The `polkit` package must be installed and the account needs a password.
- **Supported systems:** macOS 15 or later on Apple Silicon and Intel Macs, and Linux and Windows on x64 and ARM64.

**Warnings about your account.** When this computer is signed in to a CortexKit account, the vault checks about once an hour for requests to add or remove a device, link another account or delete the account. `ck health`, `ck doctor` and the computer's page in Alfonso show the request and what to do if it wasn't you. The vault itself neither approves nor stops a request.

**A new computer that nobody could approve** finishes joining your account by itself while the vault runs.

## Security

**What it stores, and where.** The store lives in `~/.local/share/cortexkit/claustrum/` on macOS and Linux, and in `%LOCALAPPDATA%\cortexkit\claustrum\` on Windows. Each record is encrypted on its own and bound to its name and version, so it can't be moved or swapped. The master key is never in that folder, and the backups that CortexKit makes don't contain it. On a Linux server the encrypted key is in the folder beside it, `~/.local/share/cortexkit/claustrum-key/`. A copy of your home folder can't be opened on another computer. A copy of the whole disk can't either, if the computer has a security chip (TPM); without one, encrypt the disk.

**What it can reach.** The sign-in and token addresses of the providers it supports; for sharing, your paired computers through Connected Devices; and, when you are signed in to a CortexKit account, the account service.

**Who gets what.** Modules and plugins get only what a grant allows, and no grant implies another. Signing and encryption keys never leave the vault; modules ask it to sign or open instead. A refusal looks the same whether a credential doesn't exist or isn't granted, so it never reveals what you store. Changes need the master key, which `ck auth` uses for you, or your approval.

**Approvals.** Fonso secrets are released only after you approve, in the Alfonso app on this computer or on a paired phone. Both ask you to verify it's you. A question from a Fonso's worker waits up to 24 hours for you, so you can also answer it later; "Once" then counts for 10 minutes from your yes. A question from the Fonso itself, or for SSH, `sudo` or deleting a secret, ends after 10 minutes. The Fonso then asks again when it needs the secret. New plugins and added access for a module or plugin also need your approval, at the terminal, in the Alfonso app or on your phone.

**Saved keys for programs.** An API key for a Fonso can have websites, programs, or both. Use `ck auth secret put --programs-only` for a one-line key with no website, and `ck auth secret program` to list, add, confirm or remove places. The list shows the confirmed file and the last reading. Confirm a changed file before it can be used again. The places are local to this computer; keys without websites sync only to vaults that understand them, not with their places.

Each program run asks separately, ends after 10 minutes and can be allowed only once. The card shows the paths, arguments and working folder. The program gets the value on standard input, and CortexKit can't check what it does with it. An open request or an unused yes ends when the vault opens its store, including after a restore. Runs aren't supported on Windows or forwarded to another computer. See [the runbook](../operator-runbook.md#give-a-saved-key-to-a-program-on-this-computer) for commands, cancellation and what to check after restoring a backup.

**Approval key.** On a computer without a keyring or Windows Hello, the vault keeps the Alfonso app's approval key. Such a key is weaker than one in a security chip: the vault keeps it in software, so a program that runs as you and can open the vault could copy it.

**Audit log.** Every change is recorded in a tamper-evident log: an edited, reordered or inserted entry fails `ck auth verify-audit`.

**What your paired computers get.** For a shared login, a paired computer gets only the access token, keeps it in memory and never saves it; the refresh token stays in the vault that holds the login. Most access tokens end within hours. A Claude sign-in is different: its token works for up to a year, so somebody who takes over a paired computer could copy it. The login itself goes to another of your computers only when you move the login there, and then encrypted for that computer alone. Saved API keys, cookies, connection strings and Fonso secrets are copied, encrypted, to the paired computers you share with, and stay in sync. A sudo password is copied too, but it works only on the computer where you saved it; the others just list it. Signing keys are never copied this way. You can stop this:

- For everything on this computer: set [`login_sharing`](#login_sharing) to `false`.
- For saved keys and secrets only: set [`secrets_sync`](#secrets_sync) to `false`. Copies that already exist stay.
- For one key or secret: mark it "this computer only", with `ck auth this-computer-only --id <id>`, or `ck auth secret this-computer-only --name <name>` for a Fonso secret. This deletes it from your other computers, unless they have a different value: then they keep theirs. Mark a sudo password on the computer where you saved it.
- For one computer: turn off sharing the vault with it in Connected Devices.

If two computers have different values for the same key or secret, each goes on with its own until you choose one; `ck auth list` and the desktop app show them all and which one this computer uses. Your choice then applies everywhere. If a computer loses its vault, the others keep the keys it had shared and send them back to the new one.

**Known limits:**

- Any program running as you can ask the OS key store for the master key, read a plugin's token file, or run `ck auth`. That includes a Fonso's commands where they run without a sandbox. The vault makes this detectable and revocable, not impossible.
- Deleting the newest audit entries leaves a shorter log that still verifies.
- Claude sign-ins end. `ck auth login` asks Anthropic for a sign-in that lasts a year. If Anthropic grants one, the vault can't extend it, so you sign in again before it ends; `ck auth list` shows the date, and three days before it Alfonso reminds you on the computer and on the phone. If Anthropic doesn't grant one, the vault says so and renews the login itself, but Anthropic ends it after about four weeks. The same goes for a Claude login that you imported from another program: sign in once with `ck auth login` to get one for a year.
- Some MCP servers give no way to renew a sign-in. The vault keeps such a login until its token ends, and then asks you to sign in again.
- Some providers, Anthropic among them, end the whole login when another tool uses the same refresh token. Sign in with `ck auth login` rather than sharing a login with another tool.
- Restoring a backup needs your recovery key, or this computer's own key if it is still there. The backup has the part that the recovery key opens, so nothing else must be carried over. It brings back access you revoked since. Never run a restored copy next to the live vault: both refresh the same logins and can get them revoked. The same goes for a backup from before you moved a login to another computer: once it reads that computer's list it stops renewing the login, but until then it may. Other backup tools, such as Time Machine, also copy the data folder unless you exclude it.
- Migration Assistant copies the vault together with its key, so the vault opens on the new Mac, too. Never let both Macs run it: both renew the same logins and can get them revoked. Take CortexKit off the old Mac first (`ck setup --uninstall`; your data stays there). If your account on the new Mac has another name, the vault stays closed until you run `ck auth recover`.
- If you lose every computer, the vault can't come back from CortexKit's cloud backup yet. Sign in and add your keys again on the new computer.

## Settings

The vault has two settings. They are in the file `claustrum.jsonc` in the CortexKit config folder: `~/.config/cortexkit/` on macOS and Linux, and `%APPDATA%\cortexkit\` on Windows. Edit it with any text editor. A change applies without a restart.

If [Settings protection](https://docs.cortexkit.io/how-it-works/settings) is on, approve the change in Alfonso under **Settings → Settings protection**. In a terminal, run `ck config plan` to review the change and see the command to approve it.

### `/login_sharing`

Shares this computer's logins with your paired computers, and accepts the logins they share. Default: `true`. Set it to `false` to keep this computer's vault separate:

```jsonc
{ "login_sharing": false }
```

Turning it off also removes the shared copies this computer received; access you granted by hand stays. It stops the [sync of saved keys and secrets](#secrets_sync) too, even while that setting is on: this computer keeps the keys it has, and no changes come or go. Turning it on again restores both. An invalid value never turns sharing on.

### `/secrets_sync`

Syncs saved keys and secrets between your paired computers. Default: `true`. Set it to `false` to pause updates without deleting existing copies or turning off login sharing:

```jsonc
{ "secrets_sync": false }
```

You can set it for all your paired computers; a value in this computer's file wins here.

While keys don't sync, your phone can still sign out, turn a login on again, clear a problem and revoke access on this computer, and change keys that only this computer has. To delete a synced key or change its plan or charge label, turn the sync on again first.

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
| `revoke-grant` | Revoke one grant, given the same flags | `ck auth revoke-grant --principal enrolled:<name> --selector-kind category --selector llm-provider --operation read` |
| `enroll` | List, approve, deny or revoke plugins | `ck auth enroll approve --request-id <id> --grant-requested` |
| `remote list` | Logins this vault uses from another computer | `ck auth remote list` |
| `move` | Let another of your computers hold a sign-in | `ck auth move --id chatgpt:openai --to "Mac Studio"` |
| `transfer` | Send a static key to a paired computer, or accept one | `ck auth transfer send --id apikey:groq --to <member>` |
| `secret` | Manage Fonso secrets and their grants; check for copies on a lost computer | `ck auth secret list` |
| `key status` | Where the vault keeps its master key, and whether it can be read now | `ck auth key status` |
| `recovery-key create` | Make a recovery key, or replace it with `--replace` | `ck auth recovery-key create` |
| `recovery-key import` | Use the recovery key of your other computers here | `ck auth recovery-key import --from-other-computer` |
| `recover` | Open your vault with your recovery key, for example after a lost password. `--data-dir` names a vault folder that came from another computer | `ck auth recover` |
| `events` | Why a credential stopped working | `ck auth events --limit 50` |
| `verify-audit` | Check that nobody changed the log; with `--store`, also check the vault's database for damage | `ck auth verify-audit --store` |

## Troubleshooting

**What to do when `ck auth status` isn't `ok`:**

| What you see | What to do |
|---|---|
| "Locked" | The computer was restarted. Run `ck auth unlock` and enter the vault's password. |
| "The vault's key can't be found on this computer" | Run `ck auth recover` and enter your recovery key. You don't need to stop the vault: it opens a few seconds later. See below. |
| "CortexKit's folder has moved" | The key opens only while the folder has its old path. Mount the new disk there; a link isn't enough. Or run `ck auth recover` with your recovery key. |
| "The recovery key with the ID … counts again" | You took back an update or restored a backup from before your newest recovery key. If your paper has another Key ID, make a new key: `ck auth recovery-key create --replace`. |
| "Your other computers have a recovery key (ID …)" | This computer has no recovery key yet. Use the same one: get the paper with that ID and follow the steps under **Make a recovery key** above. |
| "At the safety level Locked, only the Alfonso app can make this change" | Make the change in Alfonso. If Alfonso doesn't offer it, choose a lower safety level there, run the command, and set Locked again. |
| "The vault's folder can't be written to" | Check that the disk isn't full or read-only, then run the command again. |
| "This computer's password store is locked or doesn't answer" | Unlock your keyring, on Linux by signing in at the desktop. The vault then opens by itself. |
| A login needs signing in again | `ck auth login --provider <provider> --id <id> --replace` |
| A login couldn't be renewed for more than a day | Check the internet connection. `ck auth events` shows the provider's answer. |
| A login "is on its way to" another computer | Turn that computer on. The move then ends by itself. To stop it: `ck auth move --cancel --id <id>`. If that computer is gone for good, sign in again here with `--replace`. |
| "Your computers can't share right now" | Changes may take longer to reach your other computers. If this continues, run `ck doctor`. |
| "Some permissions you already gave are on hold" | Before using those permissions, the vault checks which ones you revoked while it was off. If this continues, run `ck doctor`. |
| `failing` | The vault can't read its data. Check that the disk isn't full, then run `ck module restart claustrum`. |

**`ck doctor`** checks that the vault's program is installed and that it runs healthy. When logins need signing in again, it names up to three of them and ends with the `ck auth login --provider <provider> --id <id> --replace` command to run. Fill in any `<provider>` or `<id>` from `ck auth list`. If it shows `ck auth usable` instead, run that: it looks into each login and says how to sign in again. Credentials it says can't be read must be added again.

Doctor can check a stopped vault's saved data, including changes saved just before a crash. It doesn't change your files. `ck doctor --full` also checks the database for damage. If the vault is using the database, Doctor skips it instead of waiting; use `ck health claustrum` to check the running vault.

**Check your recovery words without risk.** `ck auth status` shows the ID of the recovery key that counts. It must be the Key ID on your paper. If it is, you can test the words themselves:

1. Run `ck auth key status`. Go on only if it says "It is open now", and if `ck auth status` names no unfinished change of the recovery key.
2. Stop the vault: `ck module stop claustrum`.
3. Run `ck auth recover` without `--data-dir` and enter the words. `already_recovered` means that they are right. If they aren't, the command says so. Either way the vault stays as it was. A list of access to check, which the command may add, matters only after a restore.
4. Start the vault: `ck module start claustrum`.

**Common problems:**

- *A login keeps needing sign-in.* `ck auth events` shows why. If a module reported a refusal but the vault's own refreshes were fine, try `ck auth reactivate --id <id>`; if it fails again soon, sign in again with `--replace`.
- *"Locked. Enter the vault's password with `ck auth unlock`."* The computer was restarted. Run the command there once. Modules and Fonsos that need the vault wait until then and go on by themselves.
- *"The vault's key can't be found on this computer."* Your saved logins and keys are still there, but the key that opens them is gone.
  - On Windows this happens when somebody else, such as an administrator, resets your Windows password: Windows then can't read what it had saved for you. Changing the password yourself doesn't do this.
  - On a Mac it happens with a new login keychain, and on Linux with a new or emptied keyring.
  - If you have a recovery key, run `ck auth recover` and enter it. The vault notices the key by itself and opens within half a minute, without a restart.
  - If the vault keeps its key in a file, put that file back, for example by connecting the drive it is on.
  - On a Linux server it happens after a new installation, and on some systems after an update of the computer's firmware or of Secure Boot.
  - Without a recovery key, only a backup of this computer that contains the key helps. On a Mac that is a Time Machine backup: since macOS 26.4, a login keychain that you only copied from another Mac or disk doesn't open. If there is none, nothing in the vault can be opened any more. Make a recovery key once the vault is open again: `ck auth recovery-key create`.
- *The right password is refused, or "CortexKit's folder has moved".* On a Linux server the key opens only while CortexKit's folder has the path that it had when the key was made. If you moved your home folder to a bigger disk and left a link, mount the disk at the old path instead, or use your recovery key: `ck auth recover`.
- *The master key can't be found (exit code 4).* `ck auth key status` shows where the key should be and why it can't be read. On a Mac, unlock your login keychain. On Windows, sign in as the vault's owner. On a Linux desktop, sign in at the computer itself: a login over SSH doesn't open the keyring. After a new installation of the system, get the vault back with your recovery key: `ck auth recover`. Never create a new master key: the store can't be read without the original.
- *Your network inspects connections or needs a proxy.* The vault reaches providers through the proxy in `HTTPS_PROXY`, or else the one in the macOS or Windows network settings, and it accepts the certificates your computer trusts. It never goes around a proxy that doesn't answer; `ck auth login` then says that it was the proxy. On Linux, set `HTTPS_PROXY` for the service, not only in your shell.
- *A plugin can't see a credential.* Check `ck auth enroll list` and `ck auth grants`. A category grant reaches only credentials in that category.
- *"… belongs to …, but you signed in as …"* The browser was signed in to another account than the one you saved. Answer no to keep the saved login, and pick the right account in the browser. `ck auth` also asks when you chose another organization of the same Claude account, another ChatGPT workspace, or when the saved login doesn't say which account it belongs to. To keep both accounts, save one under another name, such as `oauth:anthropic:work`.
- *"The login … lives on Mac Studio."* Another of your computers holds this login and renews it. Sign in to it again there, with the command from the message. To use another account on this computer, save it under another name, such as `oauth:anthropic:work`.
- *A sign-in doesn't appear on another computer.*
  1. On the computer where you signed in, check `categories` in `ck auth list --json`. Automatic sharing covers `llm-provider` and `connector`. By default this includes Cursor, but not Devin, DigitalOcean or Snowflake. Check `ck auth member list` for access you granted separately.
  2. In Connected Devices, check that the computers are paired and share the vault. Check [`login_sharing`](#login_sharing) on both computers. If you ran `ck auth federation mapping off`, that vault no longer accepts requests from paired devices.
  3. On the other computer, run `ck auth remote list` to see which sign-ins reached it.
- *The audit check fails.* A message about no key slot means the wrong key or vault, not tampering.
