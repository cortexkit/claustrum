# Operator runbook

How to install, provision, operate, back up and upgrade the claustrum credential vault.
The parts and the rules behind each step are in [the architecture](architecture.md); the
consumer-facing wire surface is in [the wire contract](wire-contract-v1.md).

There are two programs:

- **`ck-claustrum`**, the daemon. The CortexKit supervisor (`subc`) runs it; it serves the
  read surface (`credential.get`, `get_many`, `status`, `report_auth_failure` and the
  scoped operations) over the route channel, and the authenticated admin surface. It is
  shipped by the `credentials-module` package, and its module id is `claustrum`.
- **`ck-auth`**, the operator CLI, invoked as `ck auth <verb>`. It is the only write
  surface an operator uses. Most verbs commit through the **running** daemon with no
  downtime; some are offline-only (see [the single-writer rule](#the-single-writer-rule)).
  `ck auth help <verb>` prints each verb's flags and semantics.

## Locations, flags and environment

On a standard install admin commands need **no flags**: the vault data directory and the
running daemon's connection file are both auto-discovered. The flags matter only for a
non-default location (a test vault, a second vault on one machine, or a key held outside
the OS store).

All admin commands accept `--data-dir <dir>` (the directory holding `store.db`),
`--subc <file>` (the supervisor connection file) and `--key-path <file>` (an operator key
file instead of the OS store). An explicit `--data-dir` targets that vault and stays
offline unless a connection file is also given.

**`--data-dir` must be `<data_home>/cortexkit/<module_id>`**, where `<module_id>` is the
`subc.jsonc` module key, `claustrum`. The supervised daemon derives its store path from the
module id verbatim, so a CLI pointed elsewhere opens a *different*, empty vault under a
different key scope. On a default desktop:

```sh
DATA_DIR=~/.local/share/cortexkit/claustrum
```

**The vault itself also takes `--key-path <file>` and `CK_MASTER_KEY_PATH`.** Setup writes the
first into the service's settings when you choose a key file. Both must agree with the recorded
`key-source` (see [section 2](#2-bootstrap-the-master-key)), which makes them unnecessary. One
exception: if the key is behind a password now and the file that `--key-path` names is gone,
the vault starts without it and writes a warning to its log.

The supervisor supplies the other environment the vault is sensitive to:
`XDG_DATA_HOME` and `XDG_RUNTIME_DIR` (which move the data directory and the connection
file) and `SUBC_MODULE_ID` / `SUBC_LAUNCH_NONCE` (identity, echoed at registration).
The nonce may instead arrive through an inherited descriptor. Nonce possession, not
parent/child ancestry, controls route identity: the vault consumes and closes that
descriptor before spawning children, while an environment fallback may be inherited
unless scrubbed. Launchers must scrub nonce environment variables and close nonce
descriptors before starting untrusted helpers. Helpers that should be anonymous must
omit `consumer_identity` on `route.open` (`consumerIdentity: null` in subc-client);
`ck auth` and the TypeScript vault client do this explicitly. Do not assume merely
spawning a child strips the supervising module's identity.
**Moving the data directory does not start a fresh vault**: the daemon never bootstraps,
so a relocated vault finds no key for its new scope and refuses to serve rather than
coming up empty. The scope is the folder's real path, with links followed. So a link at the
old place doesn't help, but a disk mounted there does. See
[Move the folder to another disk](#move-the-folder-to-another-disk).

`CK_GOOGLE_OAUTH_CLIENT_ID` / `CK_GOOGLE_OAUTH_CLIENT_SECRET` and the `CK_ANTIGRAVITY_*`
pair override the embedded public OAuth clients. A wrong value fails loudly at the
provider, so no procedure below uses them.

### Windows: vault still in the Roaming folder

On 28 November, subc-daemon 0.54.8 switched the default Windows data home from
`%APPDATA%` (Roaming) to `%LOCALAPPDATA%` (Local). If the old vault is still in
Roaming and there is no `store.db` in the default Local vault, `ck auth` refuses
with exit code 41 and the module reports the same problem in `ck doctor`.
Nothing moves automatically. Do not run `ck auth bootstrap`: the records you
want are in the old vault.

1. Stop the vault: `ck module stop claustrum`.
2. In an interactive terminal, create a recovery key for the old vault. Keep the
   words somewhere safe and wait for `Saved`. If you've already created and kept
   the recovery words for this vault, use those instead of making a new key.

   PowerShell:

   ```powershell
   ck auth --data-dir "$env:APPDATA\cortexkit\claustrum" recovery-key create
   ```

   Command Prompt (`cmd`):

   ```bat
   ck auth --data-dir "%APPDATA%\cortexkit\claustrum" recovery-key create
   ```

3. Move the entire vault folder, including its `recovery` directory. Before
   moving, make sure `%LOCALAPPDATA%\cortexkit\claustrum` does not exist. If it
   contains only logs from an earlier failed startup, set it aside first. If it
   contains vault data or you are unsure, stop; do not merge or overwrite vaults.
   Create the parent folder if needed, then move the old folder:

   PowerShell:

   ```powershell
   New-Item -ItemType Directory -Force "$env:LOCALAPPDATA\cortexkit"
   Move-Item -LiteralPath "$env:APPDATA\cortexkit\claustrum" -Destination "$env:LOCALAPPDATA\cortexkit\claustrum"
   ```

   Command Prompt (`cmd`):

   ```bat
   if not exist "%LOCALAPPDATA%\cortexkit" mkdir "%LOCALAPPDATA%\cortexkit"
   move "%APPDATA%\cortexkit\claustrum" "%LOCALAPPDATA%\cortexkit\claustrum"
   ```

4. Recover the master key at the new location. Credential Manager looks up the
   key by vault folder, so the move alone does not make the key available in
   Local. Enter the recovery words when prompted, not as command arguments.

   ```sh
   ck auth recover
   ```

5. After recovery succeeds, start the vault: `ck module start claustrum`.
   Use `ck auth list` to confirm your records are present.

## The single-writer rule

There is exactly one writer at a time, always. What changes is **who** it is.

When the daemon is running it holds the vault's single-writer lease, so the CLI cannot
open the store directly. Instead the CLI sends the operation **to** the daemon over the
route plane, and the daemon performs the write, serialized against any in-flight token
refresh. A Fonso (your long-lived AI partner) can keep reading credentials while
you sign in to a provider again. No downtime is needed.

Each operation is authenticated by a challenge-response MAC over the exact operation
bytes, keyed from the **master key**, with a single-use nonce. A caller without the master
key cannot mutate anything, and a compromised daemon cannot authorize a mutation it was
not given.

When the daemon is **not** running, the CLI takes the lease itself and writes directly.
Same operations, same audit chain, same master-key requirement.

**Offline-only verbs.** These commands always require the daemon stopped, because they
operate on the store as a whole:

| verb | why it is offline-only |
|------|------------------------|
| `bootstrap` | creates the vault; there is no daemon yet |
| `rotate-master-key` | re-wraps every record and the sealed audit key in one transaction |
| `recovery-key import`, `recover`, `recovery-key create --replace --discard-pending` | import from a connected computer or manage recovery material under the lease; see [section 10](#10-backups-and-restore) |

Every other write verb commits through the running daemon, and falls back to the offline
lease path automatically when no daemon is reachable. If the vault is restarting or
starting, the CLI refuses with a try-again message instead of taking the offline path,
which the draining vault still holds. `ck auth login` waits instead, for up to a minute, so a
finished sign-in isn't lost.

General exit codes (recovery-specific codes are in [section 10](#recovery-exit-statuses)):

| code | meaning | what to do |
|-----:|---------|------------|
| 0 | success | — |
| 3 | the daemon holds the lease and this verb needs it, or recovery-key create or export has no connection file | stop the daemon and retry, or supply `--subc` for online create or export |
| 4 | master key could not be resolved (key store shut, password not entered since the last restart, key absent, or wrong) | run `ck auth unlock` if the message says `Locked`, or `ck auth recover` if it says that the vault's key can't be found; if it says the command isn't allowed to read the vault's folder, run it in your own terminal and not in a sandbox; otherwise `ck auth key status` shows where the key is and why it can't be read; see [section 2](#2-bootstrap-the-master-key) |
| 5 | **indeterminate**: the op reached the daemon but the reply was lost | see below |
| 6 | `revoke-handle` matched no live handle | check the handle or stored `handle_hash`; accept 6 only if an already-revoked handle is expected |
| 51 | the new password for the vault is shorter than 12 characters | choose a longer one |
| 52 | the password for the vault is wrong; nothing was changed | try again; if it is lost, use [your recovery key](#a-forgotten-password) |
| 41 | the old Windows vault is still in the Roaming folder | run `ck auth help windows-roaming` |
| 50 | `bootstrap` found that only a password can keep this vault's key; nothing was written | give the vault a password; `ck setup claustrum` asks for one |
| 53 | `bootstrap --replace-empty` found a vault that isn't empty, or that it couldn't read; nothing was changed | if its password is lost, use [your recovery key](#a-forgotten-password) |
| 54 | a move flag (`bootstrap --replace-empty` or `recover --set-aside`) is not supported for a scoped vault, or the service asked for Keep both preparation on Windows | recover into another empty folder instead of moving a scoped vault; Keep both vault preparation is available only on Linux and macOS |
| 1 | usage, IO or other error | read the message |

**Exit code 5 needs care.** The operation was sent to the running daemon and the
connection dropped before the outcome came back, so it may or may not have committed. Do
**not** blindly retry: check with `ck auth list` (did the credential's version change?)
or `ck auth audit` (is there an entry for it?), then act on what you find.
Interactive import identifies the uncertain credential and stops the batch immediately;
later selected accounts are not written. Earlier successful rows remain committed.

A **refusal** from a live daemon is terminal: the CLI never retries it offline.
**No reachable daemon** means nothing was dispatched, which is why falling back to the
offline path cannot double-execute.

**Recovery-key exception.** A `recovery-key create` confirm refusal can arrive
after a recovery file was written or the words were shown. The CLI never removes
a written file after confirm. Exit 45 is not exit 5: keep the file or words and
their key id. Stop the vault, wait for it to exit, start it again so it can finish
any pending change, and run `ck auth status`. If it shows that id kept, keep the
copy. Discard it only when status is readable, no change is pending, and the
vault reports a different id or no kept key. If you have an older copy, keep it
until you know which key the vault kept.

---

## 1. Install

`ck setup claustrum` installs the vault through the CortexKit dispatcher, installing the
supervisor core first by construction. The binaries live in
`~/.local/share/cortexkit/bin/`, with `ck-auth` also symlinked into `~/.local/bin/` for the
`ck` dispatcher.

**Claustrum releases require subc-core (the supervisor core), version 0.25.48 or newer.**
Before installing v0.7.0, run `ck upgrade` to get that core. Do this before `ck setup claustrum` or a release-page install.
If you undo the update at the standard safety level, core 0.25.48 through 0.25.50 starts the rollback without asking.
It can restore permissions you revoked on this computer since the update. A revocation shared
across computers can still apply. Check Permissions afterwards.

The supervisor runs the daemon from its `subc.jsonc`, with the vault module marked
`reserved: true` and a `sqlite` storage section. `reserved: true` means only the process
the supervisor spawned, echoing its launch nonce, can register as `claustrum`.

Verify the install:

```sh
ck-auth --version          # prints the build revision
ck auth status             # after bootstrap: health ladder + inventory
```

### Release assets

For manual downloads, choose the suffix matching your system:

| System | Asset suffix |
| --- | --- |
| macOS on Apple Silicon | `darwin-arm64` |
| macOS on Intel | `darwin-x64` |
| Linux on x64 | `linux-x64` |
| Linux on ARM64 | `linux-arm64` |
| Windows on x64 | `windows-x64` |
| Windows on ARM64 | `windows-arm64` |

Each target has `ck-claustrum-<suffix>.zip` and `ck-auth-<suffix>.zip` archives, each with
a matching `.zip.sha256` sidecar. The macOS packages require macOS 15 or later.
On macOS, the vault's ZIP holds an app, `Credential Vault.app`, so that macOS shows that
name in its permission windows. The program is inside, at `Contents/MacOS/ck-claustrum`.
Copy or move the whole app: macOS ends a copy of the program that lacks the rest of it.
`ck-auth` is a plain program. Both are Developer ID signed and notarized before their
checksums and upload. The app carries Apple's notarization ticket. A plain program can't,
so Gatekeeper may ask Apple the first time `ck-auth` starts.
Each release also attaches the vault's documentation as `module-claustrum.md` with a
matching `module-claustrum.md.sha256` sidecar. The Intel macOS assets are cross-compiled
on Apple Silicon; the other assets build on their target architecture. Each `.zip.sha256`
holds the SHA-256 digest of the zip bytes. Downloading
with `curl` does not apply macOS's quarantine attribute. A manual install does not
self-initialize: run `ck auth bootstrap` before enabling the module, or the daemon
exits with `no master key has been provisioned` (see
[section 2](#2-bootstrap-the-master-key)).

Before a commit lands on master, `ci.yml` runs the native test suites for it on Apple
Silicon macOS, Linux x64, and Windows x64. After the landing, the run on master takes over
the train's result when every job of it succeeded, and links to it. It runs everything
itself when the push changes `Cargo.lock`, a `Cargo.toml` or `ci.yml`, and once a day.
A rehearsal and a release both ask for a run in which every job succeeded, and refuse
without one. `python3 scripts/green-run.py require <commit>` answers the same question; it
needs `GITHUB_REPOSITORY=cortexkit/claustrum`.
A release rehearsal runs the native suites for Intel macOS, Linux ARM64, and Windows ARM64.
The Intel proof downloads both finished Intel ZIPs, verifies their checksums, signatures,
and notarization, starts the two programs, and runs the native Rust suites, including the
real-daemon tests. Publishing requires this job to succeed in the selected rehearsal.

A release publishes the packages of a rehearsal byte for byte and builds nothing itself:

1. Rehearse the commit on master. This builds the packages for all six platforms and
   touches no GitHub release:

   ```sh
   gh workflow run release.yml --ref master -f rehearse=true
   ```

   Look for **Verify all uploaded assets** in the run. The archives, module page, checksums
   and manifest are workflow artifacts, not release downloads. The `rehearsal-release-text`
   artifact holds the release title and text so they can be read before a tag exists. A
   rehearsal needs no tag and warns about development-only code that would block a public
   release.
2. Download the packages, install them and test them:

   ```sh
   gh run download <run id> --dir rehearsal
   ```

   Don't re-run a run whose packages were tested: that replaces them.
3. Try the publishing half. It does all checks of a release for the dispatched commit and
   lists what a release would upload, but creates, uploads and publishes nothing:

   ```sh
   gh workflow run release.yml --ref master -f rehearse_publish=true
   ```

   A docs address that doesn't answer yet and development-only code give only a warning
   here. Both stop a release.
4. Tag exactly the rehearsed commit (`headSha` in
   `gh run view <run id> --json headSha`) and push the tag. The release refuses if that
   commit has no successful rehearsal.

Both dispatches run for the newest commit on master. If master has moved on since the
rehearsal, pass a branch that points at the rehearsed commit as `--ref` in step 3.

If a commit has several successful rehearsals, the release refuses and lists their ids.
Name the one whose packages were tested:

```sh
gh workflow run release.yml --ref master -f tag=v<version> -f tested_run=<run id>
```

`tested_run` works with `rehearse_publish` too. Artifacts expire after 90 days, GitHub's
default. After that, rehearse the commit again and test the new packages.

## 2. Bootstrap the master key

The master key encrypts every credential at rest. It is created once and never
regenerated by bootstrap. Repeating bootstrap is idempotent (exit 0): it prints
`already provisioned …; nothing to do` instead of the initial `provisioned …` message,
and never clobbers the existing key. A vault sealed behind a password can be provisioned
already without being open. For a [scoped vault](#keep-both-on-a-copied-computer), an
unreadable slot is not proof that the vault has a key or that it is safe to make one.

The master key never lies on the disk in plain text, unless you name a key file of your
own (below). Where it is depends on the system:

| OS | Master-key storage | Requirements |
| --- | --- | --- |
| macOS | Keychain generic passwords | An accessible login keychain |
| Windows | Credential Manager per-user generic credentials, protected by DPAPI | Run as the vault owner with access to their credential store. The item uses enterprise persistence, so on a domain account with a roaming profile it roams with that profile. Use a key file on such machines if the key must stay on one host |
| Linux with a desktop (`secret-service`) | Secret Service default collection (GNOME Keyring or KWallet) over the D-Bus session bus | A reachable service and an already-unlocked collection |
| Linux without an open keyring (`system-credential`) | A file that `systemd-creds --user` encrypted for this computer and this account | systemd 256 or newer (Ubuntu 26.04, Debian 13, Fedora 41 or newer) |

```sh
ck auth bootstrap --data-dir "$DATA_DIR"
```

**On Linux, `bootstrap` tries the ways in this order** and takes the first that works: the
keyring, then `system-credential`. It really tries: it stores a random test value under a
name of its own, reads it back and deletes it. If neither works, only a password is left:
`bootstrap` writes nothing and exits 50. A vault that has a key keeps its way, even when
another way starts to work later.

To see the answer without setting anything up:

```sh
ck auth bootstrap --check          # a sentence for a person
ck auth bootstrap --check --json   # {"key_source":"system-credential","existing":false,"why":"No keyring is open."}
```

`key_source` is `secret-service`, `system-credential` or `password` (on macOS `keychain`,
on Windows `credential-manager`, and `file` for a key file you named). `existing` says
whether the vault has its key already. `why` is there when the first way isn't the one
that works. The exit status is 0 for every answer, also for `password`.

`ck auth key status` shows where a vault keeps its key and whether the key can be read
now. With `--json` it prints `key_source` (`null` without a key), `open` and `never_used`.
`never_used` is `true` only for a vault that never held anything of yours, also while it is
locked. Without a vault, or if it can't be read, it is `false`. `has_recovery_key` says
whether a recovery key opens this vault, also while it is locked. It is left out without a
vault, or if that can't be told.

**The key that systemd encrypted.** It lies in a folder beside the vault's folder, with
`-key` added to the name: `~/.local/share/cortexkit/claustrum-key/` for the usual vault. The
folder has mode `0700`, its files `0600`, and the vault refuses them if they belong to
another account or are open to others. The vault runs `/usr/bin/systemd-creds` and hands
the key over in a pipe, never in the arguments or the environment. The key opens by itself
after a restart, on this computer and for this account only, while the vault's folder keeps
its path.

- **Make a recovery key when the vault keeps its key this way** (`ck auth recovery-key
  create`). With systemd 256 and 257 (Debian 13, Fedora 41 and 42) and a security chip in the
  computer, the key is also bound to the state of Secure Boot. An update of the firmware or of
  the Secure Boot lists, or switching Secure Boot on or off, can then end it, and only the
  recovery key brings the vault back. systemd 258 and newer don't bind the key to that.

- With a security chip (TPM) in the computer, a copy of the whole disk is worthless too.
  Without one, systemd's own secret is on the same disk, in `/var/lib/systemd/`. Then a copy
  of the home folder is worthless, but a copy of the whole disk is not. Encrypt the disk if
  that matters to you.
- A new installation of the system, another computer or another account can't open the
  file. Bring the vault back with its recovery key: `ck auth recover`. A key file that
  doesn't open is kept beside the new one, with `.unopened` added.
- `master-key.cred.folder` beside it holds, in the open, the path of the vault's folder that
  the key was made for. A vault that was moved can then say where its key still opens.
- A program that runs as your account can ask systemd for the key, as it can ask an open
  keyring.

All native stores keep independent current and next slots for crash-safe rotation,
named by the canonical vault directory and, for a scoped vault, its scope. The Linux and
Windows stores never request an interactive unlock. On macOS it depends on the session.
In a logged-in desktop session,
reading a locked keychain shows the system's unlock prompt, and the vault waits until
someone answers it. Over SSH or a VM tool, the read is refused at once as locked.

**A Linux vault whose key is in the desktop keyring needs that keyring unlocked.**
An SSH login doesn't unlock it, and automatic desktop login can leave it locked too.
Unlock the keyring at the desktop. A running vault then opens by itself. If you are
moving to a new computer, run `ck machine replaces-old` again on that computer after
unlocking the keyring. A new vault on a server needs
no keyring: `bootstrap` finds one of the other ways. Once a vault has a key, a missing bus,
an absent default collection or refused Credential Manager access is a refusal, not
permission to choose another store.

On macOS the keychain write needs the owner's login session, not just their user id. A
bootstrap run from a plain `sudo` shell or a remote command channel (SSH, a VM tool) fails
with `SecKeychainItemCreateFromContent ... Write permissions error`. Run it inside that
user's session instead, for example
`sudo launchctl asuser "$(id -u <user>)" sudo -u <user> ck auth bootstrap --data-dir "$DATA_DIR"`.

**A password (Linux server without a desktop):** the key is sealed with a password that you
choose. After each restart of the computer the vault is locked until you enter it once.

```sh
ck auth bootstrap --password-stdin < password.txt   # a new vault; Setup does this for you
ck auth unlock                                      # after each restart of the computer
ck auth key password                                # change the password
```

A program that asked the person itself pipes the password to
`ck auth unlock --password-stdin --json` and reads one JSON line: `{"v":1,"result":"opened"}`,
`"already_open"`, or `"refused"` with a `code` (`wrong_password`, `no_password` or
`unavailable`) and a `message`. The exit status is that of the plain command, 52 for a wrong
password. There is no wait after wrong ones: each check is slow on purpose, and whoever can run
the command can read the sealed file anyway.

- The password needs at least 12 characters. There is no other rule.
- `ck auth unlock` keeps the vault open until the computer restarts, also when the vault is
  updated or restarted. The password itself is stored nowhere.
- **A server needs lingering for the account:** `loginctl enable-linger`. Otherwise
  CortexKit stops when nobody is logged in.
- **Logging out doesn't reliably close the vault.** On Ubuntu 24.04 it is still open at the
  next login, also without lingering. Only a restart of the computer closes it for certain.
- The sealed key is in `sealed-key.json`, in a folder beside the vault's folder with `-key`
  at the end of its name: `~/.local/share/cortexkit/claustrum-key/`. It must belong to the
  vault's account, with mode `0700`, and the file with mode `0600`. A copy of it is useless
  without the password. Restoring only the vault's folder on another computer needs your
  recovery key, as with every other way of keeping the key. `sealed-key.json.folder` beside it
  holds the path of the vault's folder that the key was made for, in the open.
- While the vault is open, the key that opens the file is in the Linux kernel's key memory
  for this account. A program that runs as the same account can ask for it there, as it can
  ask an open keyring.
- A check of the password uses 256 MiB of memory for a moment. A computer with less than
  1 GiB of free memory when the password is set uses 64 MiB, for longer.

**A locked vault stays up.** It answers every request with "locked, try again later", and
`ck health` shows "Locked. Enter the vault's password with `ck auth unlock`." It
opens no file of the store, so `ck auth unlock` works beside it. Within a second after the
password, the running vault starts to serve. You don't need to restart it.

**A vault whose key is missing stays up, too.** It answers every request with "locked, try
again later", and `ck health`, `ck auth status` and `ck doctor` say what brings the key back.
**Don't stop the module for this:** the closed vault holds neither its store nor its lease, so
`ck auth recover` works beside it. The vault looks for its key every 5 seconds, on macOS every
30. When the key is there and the command has finished, the vault starts to serve in the same
process. `metrics.locked` in its health says what is wrong:

- `key_missing`: there is no key on this computer that opens the vault. Windows, for example,
  can't read what it had saved after an administrator reset the account's password. Run
  `ck auth recover`. Without a recovery key, restore the key if a backup of the computer has it,
  or start again if the vault was never used (below). Otherwise nothing in the vault can be
  opened any more. If the vault's folder has moved, the sentence names the folder's old path:
  the key opens only there. If the vault has a key file, put it back or
  connect its drive. If you did and the vault stays closed, `ck auth key status` says why the
  file isn't accepted.
- `key_store_unavailable`: the Linux keyring or Windows Credential Manager is locked or
  doesn't answer. Sign in at the desktop.

The log has one warning with the precise error when the vault closes, and one line when it
opens.

On macOS the vault stays up like this only while the login keychain has no entry for it at all.
If the keychain is locked, or its entry belongs to another vault, the module ends with an
error as before. Opening such an entry can make macOS show a window, and a vault that looks
again and again would bring that window back every half minute. While it waits, the vault only
asks whether there is an entry, which shows no window, and opens a new entry once.

A vault that was never set up also ends with an error, and so does one whose key file is unsafe
or whose `key-source` can't be read.

#### Move the folder to another disk

A key that the system encrypted, or that is behind a password, opens only while the vault's
folder has the real path that it had when the key was made. If you copy the home folder to a
bigger disk and leave a link, the vault can't open its key, and the right password is refused.
Mount the bigger disk at the old path instead. If the folder has moved already, give it its old
path back the same way, or run `ck auth recover` with your recovery key: it makes a key for the
new path. Make a recovery key before you move anything.

**Move an existing vault behind a password.** Stop the vault (`ck module stop claustrum`),
run `ck auth key password`, and start it again. The key is sealed, read back and compared
before the old key is deleted. If the command is stopped halfway, the vault still opens;
run it again. If the old key can't be deleted, a warning names the place: delete it there
yourself. Remove any `CK_MASTER_KEY_PATH` that named the old key file; a `--key-path` that
Setup wrote into the service's settings can stay.
A scoped vault can change its password if it already uses one, but this command cannot
move its key from another source.

#### A forgotten password

Nobody can recover the password. While the vault is locked, run `ck auth recover` with your
recovery words or file, in a terminal (a program sends both as
[described below](#restore-the-vault)). If the computer has no other place for the key, it
asks for a new password. The old sealed file is then kept beside the new one as
`sealed-key.replaced.json` (`sealed-key-<scope>.replaced.json` for a scoped vault).
Delete it once the vault opens.

The computer keeps an opened key until it restarts, also while the vault is stopped. As long as
that lasts, `recover` finds nothing to do and says so. Restart the computer first.

**An unscoped vault that was never used can start again.** If you lost the password before
you put anything into the vault, for example because Setup was interrupted, you need no
recovery key:

```sh
ck module stop claustrum
ck auth bootstrap --replace-empty                                  # if the computer can keep the key itself
ck auth bootstrap --password-stdin --replace-empty < password.txt  # with a new password
```

The old vault moves to `<vault folder>.aside-<date>`, its key to the folder of the same name
with `-key` at the end, and a new vault takes its place. One line says where the old one is
now. You can delete both of these folders. A vault that holds anything, or that can't be read,
stays as it is, and the command exits 53. A password that is too short, a running vault or a
computer that can't keep a key is noticed before anything moves. If the command is stopped
halfway, run it again. A vault that is closed because its key or password is missing needn't be
stopped, except on Windows: there its open log file keeps the folder from being moved.
For a scoped vault, `--replace-empty` exits 54 without moving it. If setup adopted a
locked sealed key but the store has never been keyed, follow setup's advice to move the
named sealed file out of `claustrum-key`, then run setup again with a new password.

**Operator key file:** for a computer that gets the key from a secret store of its own, for
example from a deployment tool. The file holds the key in plain text, so use it only if
something else protects it. A server doesn't need it. The key file **must live outside the data
directory** (co-locating the key with the ciphertext defeats at-rest encryption); the CLI
refuses a key path inside `--data-dir`.

```sh
ck auth bootstrap --data-dir "$DATA_DIR" --key-path /etc/cortexkit/master.key
```

Give `--key-path <file>` or `CK_MASTER_KEY_PATH=<file>` when bootstrapping. Use a directory outside the vault tree
that the daemon user owns, with the parent directory at mode `0700`, created beforehand;
bootstrap creates the key file. A usual path is
`${XDG_DATA_HOME:-~/.local/share}/cortexkit/keys/claustrum-master.key` (on Windows,
`%LOCALAPPDATA%\cortexkit\keys\claustrum-master.key`, the local folder, so the key never
roams with the profile). Never put it under `~/.config/cortexkit/`: the settings folder
holds no keys or secrets.
There is no automatic fallback to a key file.

An empty or never-keyed `store.db` left by a failed setup is still a fresh vault. Make
the OS key store available to the vault user (see the requirements above), then retry
`ck auth bootstrap --data-dir "$DATA_DIR"`. The file's mere presence does not require a
legacy key file. An existing keyed vault keeps its recorded key source; never delete its
store or generate a replacement master key to retry setup.

A `store.db` that holds records was sealed under a key already. If that key isn't on this
computer, for example because the folder came back from a backup, `bootstrap` refuses (exit
4) and names the command that brings the key back: `ck auth recover`.

On Unix every load checks that the key file is a regular file, not a symlink, owned by
the current effective user, with no group or other permission bits. Use `chmod 600 <file>`
and, if needed, `chown <uid> <file>`. On Windows every load verifies the **opened handle's
owner and DACL**: only the current user, SYSTEM and Administrators may own it or hold
grants; null DACLs, unknown grant types and grants to other users or groups are refused.
Bootstrap creates the key with a protected current-user-only DACL from first visibility,
and rotation writes a similarly protected temporary file and renames it. Provision the
key's parent directory with an owner-only DACL too.

A loosened key file is refused as `unsafe operator key file: <path> failed owner-only
Windows ACL verification: ...; restore a regular key file owned by the current user,
SYSTEM or Administrators, remove inherited and explicit grants to all other users/groups,
and retry (do not regenerate the key)`. Use the file's Security / Advanced settings to
disable inheritance and remove broad grants, including Everyone or Users, and preserve the
existing key bytes. Claustrum does not repair an untrusted key file while reading it.

The vault data directory is created or tightened to a protected owner-only DACL on
Windows; foreign owners and reparse points are refused. See
[Windows file custody](windows-file-custody.md) for every file the vault writes.

For an unscoped vault, bootstrap writes `$DATA_DIR/key-source`, a non-secret custody record. Its
two lines are `version:1` and one of `keychain`, `credential-manager`, `secret-service`,
`system-credential`, `password`, or `file:<absolute path>`. Keep it with the vault metadata, not with the secret key. Both
the daemon and `ck auth` read this choice, so later commands need no key-path override.
Unknown versions or backend names are refused, not guessed.

For unscoped vaults, both programs honour `--key-path` and `CK_MASTER_KEY_PATH`. An override must agree with the
recorded choice; a different file, or a file override for a native-store vault, is refused
with both choices named. If both override names are set they must name the same file.
Remove conflicting overrides rather than editing the record to redirect a live vault.

An unscoped vault with `store.db` but no `key-source` gets the record on its first successful key
resolution: an explicit file override records that path. Without one, macOS takes the
keychain, where such a vault is older than the record. Linux and Windows look through their
own ways for a key with the id that the store names, and record the one that has it; a vault
that came back from Backup and Restore has no record, because the backup leaves it out. If a
password file is there and locked, the vault waits for its password. If no key fits, it stays
up, closed as `key_missing`. A failed load or fingerprint mismatch writes nothing, and no key
material is moved.

### Keep both on a copied computer

On Linux and macOS, **Keep both** in `ck machine` keeps the original computer in use and
sets up a separate vault on the copy. This is different from replacing the original
computer. The CortexKit service prepares a new data root and gives it a new `machine-id`.
Before swapping the whole data root, it asks the vault to make two private, non-secret
records with the same fresh scope. This preparation creates no key:

- `claustrum/key-source` starts as a pending version 2 record. Setup records the key
  source there before writing the first key.
- `vault-key-name`, beside `machine-id`, ties that scope to the current machine ID.
  It applies only to the ordinary `claustrum` folder of this data home. It survives the
  loss of that folder and keeps the vault from looking up keys under the old names.

The original vault, its key files and its system key-store entries stay untouched. The
new vault uses different slot names even though its folder takes the same path. On Linux
the files still go in `claustrum-key`, but their names are `master-key-<scope>.cred`,
`master-key-next-<scope>.cred` or `sealed-key-<scope>.json`, depending on the source.
Preparation reports an operator key override as advice. Remove `--key-path` or
`CK_MASTER_KEY_PATH` before setup or recovery of the new vault: neither command uses
the operator file for a scoped vault.

If the vault folder is lost, setup uses the matching `vault-key-name` to look for its
own key. If Secret Service isn't available at all, setup passes it over even if it
holds this vault's key. Setup can then make a new key in another way. Secret Service
coming back later does not change the selected source. If the folder is lost again and
setup finds different leftover keys, or it finds only a Next slot, it stops. Follow the
message to remove the unneeded entries by hand or move the named files out of
`claustrum-key`, then run `ck auth bootstrap` again. A restored store needs
[recovery](#restore-the-vault), not setup.

Use the same data home as the service. When a command's environment specifies a
different data home, that command treats the service's vault as a vault in another
folder and ignores the `vault-key-name` record. If both records cease to identify the
scope (for example, `machine-id` changes, republishing `vault-key-name` fails, and
then the vault folder is lost), the vault can't be distinguished from an unscoped one
and the legacy names apply.

**Do not undo to a version that doesn't understand these records.** It can't open a
scoped vault correctly: older readers reject version 2 `key-source`, but if that file
is missing an older version uses the legacy names. An older recovery command can also
overwrite the record.

---

## 3. Log in, import or put a credential

### Credential ids

**A credential id is `<method>:<provider>[:<label>]`** (for example `oauth:anthropic`,
`apikey:deepseek`, `antigravity:google`, `oauth:anthropic:work`). The `<method>` selects the
credential kind and the refresh adapter stored with the record: `oauth` → the
provider-named adapter, `antigravity` → the `antigravity` adapter, `apikey` → a static key
with no adapter. `--adapter <name>` overrides the method default for an import. The import
is refused if the id names one sign-in provider and the adapter belongs to another, for
example `--id oauth:digitalocean:work --adapter devin`; use an id of the login's own
provider, such as `oauth:devin:work`. A name of your own stays allowed. A legacy
`<provider>[:<label>]` id (first segment not a known method) defaults to the provider's
OAuth adapter. Ids beginning with `category:` or containing `|` are refused.

### Vault-native login: the preferred path

`login` mints a NEW, independent credential that the vault solely custodies, so there is
no rotation race with another tool holding the same provider login. Run it with no flags
for an interactive picker over every provider, showing which already have a credential:

```sh
ck auth login
```

The picker covers OAuth (`anthropic`, `openai`, `xai`, `google`, `antigravity`),
device-flow (`github-copilot`, `kimi`, `meta`, and `--device` for openai and xai), custom
browser flows (`cursor`, `devin`, `snowflake`, `digitalocean`), and API-key providers
(`zai`, `openrouter`, `kiro`, `deepseek`, `groq`, `cloudflare-workers-ai`, …), which are
validated against the provider before being stored. A few API-key providers have no probe
that can tell a bad key from a good one (for example `opencode-go`, `vercel-ai-gateway`,
`cline-pass`); for those, login prints a `NOTE:` line saying the key was stored without
being checked.

For browser OAuth logins, choose whether to open, copy or show the authorization URL.
The common browser flow (including Anthropic, OpenAI and xAI) attempts a one-shot
loopback listener for local approval and accepts pasted callbacks while it listens.
With `--approve-on other`, `--no-listener`, or a failed bind, it continues without a
listener: OpenAI and xAI require the full address-bar URL after the loopback navigation
fails; Anthropic instead displays a `code#state` value to paste.

The `google`, `antigravity` and `digitalocean` logins don't use PKCE, so a callback
port held by another program could catch their code. If their local listener can't
bind, they stop before the authorization URL is shown. Retry with `--approve-on other` or
`--no-listener` for a paste-only flow. DigitalOcean waits for its bound listener first,
then offers paste if no callback arrives. Pasted values are read from stdin only,
never from command-line arguments, and are never logged. The DigitalOcean paste prompt reads terminal input
without echo, as do the Devin and Snowflake prompts that use the same reader.

Cursor login polling uses the shared HTTP transport: success and error response bodies,
including chunked responses, are limited to 1 MiB. Oversized responses fail as transport
errors rather than being loaded into memory without a bound. Redirects are not followed.

```sh
ck auth login --provider xai --replace
ck auth login --provider anthropic --id oauth:anthropic:work   # a second, labeled account
```

Default ids include `oauth:anthropic`, `chatgpt:openai`, `oauth:xai` and `oauth:meta`. A
bare `--provider openai` means the ChatGPT subscription login, not `apikey:openai`. Each
labeled account has its own credential and handles. `--replace` swaps the
credential on an existing id and **keeps its handles**; it is the usual repair for a
`needs_reauth` credential. Without it, `login` is create-only. A native login records a
`login` audit entry, distinct from `import`.

If you signed in with another account than the saved one, `ck auth login` says what differs and
asks **Replace it?**, default **No**. Without a terminal, or with `--json`, it refuses with
`account_changed` and saves nothing; add `--replace-account` to let the new account take the
place of the saved one. Handles and permissions stay; the plan and the organization of the old
account go. These count as another account, too:

- another organization of the same Claude person, such as a private and a company one;
- another ChatGPT workspace, or another person in the same workspace;
- any account, if the saved login doesn't say which one it belongs to. After one yes the new
  login says it, and the next sign-in has something to compare.

Nobody is asked when the new sign-in doesn't say whose it is, or when only one of the two names
the organization or the person. Signing in again for the same organization, as you do once a
year with a long-lived Claude login, stays without a question.

#### Programs that a plan needs

Chats on some plans run through the provider's own program: Claude Code for a Claude
plan, Antigravity for a Google Antigravity plan. After such a sign-in is stored,
`ck auth login` asks the CortexKit service whether a usable program is on this computer,
including one you installed yourself. If not, it asks once whether to install it (default
No) and shows the download. Ctrl-C during the download ends the command, and the install
goes on in the background. After ten minutes of download the command ends by itself in the
same way and names `ck harness status` for a later look. After a No, a failed install,
without a terminal or with `--json`, one line on stderr names the command instead, for
example `ck harness install claude-code`. If the service gives no answer within five
seconds, nothing is shown. None of this changes the exit code or stdout of the sign-in.
`ck auth import` doesn't ask.

#### Claude: sign in again before the token ends

Every Claude browser sign-in through `ck auth` or the desktop requests a 1-year token;
there is no extra flag. When Anthropic grants a long-lived token, the vault keeps no
refresh token and cannot extend the end date. If the grant does not qualify but contains
a usable refresh token, the vault stores a refreshing login instead. The CLI reports:

> NOTE: Claude didn't grant a sign-in for a year. The vault renews this one, but Claude ends it after about four weeks. Then sign in again.

Existing refreshing logins are not converted automatically. An imported Claude login is
always a refreshing one, so `ck auth import` says on stderr that it ends after about four
weeks, with the command for a sign-in that lasts a year. Use `ck auth list` or
`ck auth status` to see `token ends YYYY-MM-DD` in UTC on dated rows. The vault warns
when an active token has 30 days or less left (including when it has already ended).
Three days before the end it also posts one notice, on the computer and on the phone. That
needs an Agent Coordination that takes notices from the vault; an older one shows none.
On the computer that holds the login, sign in again before that date. Replace the ID in
this example with the one from the inventory and use the same Claude account:

```sh
ck auth login --provider anthropic --id oauth:anthropic:work --replace
```

If the old ID is not a Claude login ID (`oauth:anthropic` or `oauth:anthropic:<label>`),
choose an unused `oauth:anthropic:<label>` and sign in without `--replace`. Move any
consumers to the new credential before removing the old one with `ck auth remove --id <id>`.
`ck auth reactivate` cannot extend a token's life or repair an expired token.

**Kiro.** Create a long-lived `ksk_` key at https://app.kiro.dev under Account → Settings →
API Keys, then run `ck auth login --provider kiro` to store it as `apikey:kiro` (or a
labeled account). Login checks the key against Amazon Q's model catalog using bearer auth
and `TokenType: API_KEY`; a successful response verifies it, the 403 auth refusal rejects
it, and other statuses or network errors produce a warning. No profile ARN is stored or
served.

**Cloudflare Workers AI.** At https://dash.cloudflare.com/profile/api-tokens create an API
token scoped to **Workers AI** with the Read and Edit permissions. Never use the Global API
Key: it grants the whole account and does not authenticate as a bearer token. Run
`ck auth login --provider cloudflare-workers-ai`; after the token, login asks for the
Cloudflare account id (32 lowercase hex characters, shown on the dashboard's account home
and in the Workers AI "Use REST API" panel). For a non-interactive login pass
`--payload-file <token-file> --account-id <id>`. A malformed account id is refused before any
request is sent. Login then checks both values together with Cloudflare's free Workers AI
model search for that account: a 401 or an unreadable token is refused as a bad token, a
403 is refused as a token that lacks the Workers AI permissions or belongs to another
account, and other statuses or network errors produce a warning and store the token anyway.
The token is stored as `apikey:cloudflare-workers-ai` (`llm-provider`). The account id is
not secret: it is stored as the record's `account_id` identity and served to consumers on
`credential.get_scoped` and `credential.list_scoped`. `--account-id` is refused for every
other provider.

**Meta Muse subscription.** Run `ck auth login --provider meta` (or add
`--id oauth:meta:work`). The device flow prints a verification URL and code, then the
vault mints an inference key. Only that key is served; the Meta identity token and any
optional OAuth refresh token stay sealed in the vault. No live exchange has confirmed a
Meta refresh-token grant, so the vault does not use one. Login prints only whether a
refresh token and expiry fields were present, never their values. Key expiry uses a
response expiry, then the JWT `exp`, and only otherwise an **assumed 24-hour lifetime**.
The HTTP fixtures for this adapter are reconstructed from client source rather than
captured from Meta. A mint 401/403 requires re-login. An inactive or payment-required
subscription also latches `needs_reauth`, but its `subscription_required` event means
**repair the subscription first**; re-login alone cannot fix payment. A 429 or server
outage is transient.

**GitHub Copilot and Cursor.** A 401 to a renewal means that the login has ended: sign in
again. GitHub also answers 403 when it slows an account down, so a 403 alone doesn't end a
login; the vault tries again at the next read. If GitHub's 403 says that the account has no
Copilot subscription, the login latches `needs_reauth` with a `subscription_required`
event: repair the subscription, then sign in again. If an older version of the vault latched
one of these logins because of a 403, `ck auth reactivate --id <id>` brings it back.

**Google Workspace MCP.** In Google's Workspace MCP setup instructions, choose
**Personal** mode and create **your own Desktop app** OAuth client. This is
separate from the public Gemini and Antigravity clients. Sign in once per Google
account using the scopes the plugins need. Keep the Desktop client secret in a
`0600` file, never a command argument:

```sh
chmod 600 /secure/path/google-client-secret
ck auth login --provider google-workspace --client-id YOUR_DESKTOP_CLIENT_ID \
  --client-secret-file /secure/path/google-client-secret \
  --scope https://www.googleapis.com/auth/gmail.send
```

The file holds only the secret value, not the downloaded client JSON. `-` reads the
secret from stdin; keep the local loopback listener enabled (`--approve-on this`) so
the callback does not need stdin as well. The vault seals the client and refresh token.
Service Connections can use this login under its existing `connector` grant. A narrower
grant can use `google-workspace-native` to cover only Workspace sign-ins. The vault
lists the granted scopes, but only serves the short-lived access token, with the fixed
Google MCP hosts. `oauth:google` remains the Gemini CLI sign-in.

When a plugin needs another scope, sign in again to the **same** id with the added
`--scope`. The vault requests consent for the whole union and keeps the original sign-in
if any scope is unticked. Pick a different `--id oauth:google-workspace:<label>` for a
different Google account, or `--replace-account` to let it take the place of the saved one.
The same account must use the same Desktop client:

- **CLI, vault daemon running:** give both client flags again and use the normal online
  admin route. The CLI reads the previous scopes from non-secret local metadata.
- **CLI, daemon stopped:** omit both flags to reuse the sealed Desktop client.
- **Desktop:** the sign-in sheet reuses the saved client on re-consent; no restart or
  client secret is needed.

`--json` writes the outcome on stdout and browser instructions on stderr. No CLI outcome
includes the client or tokens.

**Slack MCP.** The official server is `https://mcp.slack.com/mcp`; the vault lists
only `mcp.slack.com` as a destination for the Slack access token. Each person
signs in using their own app; Slack does not register one for you during sign-in.

1. Create an internal Slack app in the workspace you want to authorize.
2. In the app settings, under **Agents**, turn on **Slack MCP Server**.
3. Under **OAuth & Permissions**, add `http://localhost` and `http://127.0.0.1`
   as redirect URLs. The vault uses an available loopback port and callback path.

Use the Slack plugin's declared `connector.auth.scopes`, one `--scope` per value.
For example, for a plugin requesting `search:read`:

```sh
chmod 600 /secure/path/slack-client-secret
ck auth login --provider slack --client-id YOUR_SLACK_CLIENT_ID \
  --client-secret-file /secure/path/slack-client-secret --scope search:read
```

The file contains only the client secret. Use `--client-secret-file -` with
`--approve-on this` to read it from stdin. With an interactive terminal and no
client flags, the CLI prompts for the app credentials on first sign-in.
Desktop and CLI with the daemon stopped can reuse the sealed app on re-sign-in;
CLI with the daemon running needs both client flags again. To add scopes, sign in
to the same id; the vault asks for the new and previously granted scopes together.
Use `--id oauth:slack:<label>` for a different workspace, user, or app. If another
credential takes the id while you are in the browser, nothing is saved, and the CLI
says whether to run the command again or to use a new id. Slack
token rotation is optional. If Slack revokes a rotating token, sign in again.

### Import an existing login

**For a login, use `ck auth login` rather than `import` when you can.** It gives the vault
its own login, next to the one in the other program. An imported login is the same login in
two places. OpenAI, Anthropic and Antigravity replace a login's token at each renewal and end
the whole login when two programs renew it, so both programs would ask you to sign in again.
If you import a login anyway, the other program must stop using it: sign in again there right
after the import, or remove the login there. The picker names each program and login before it
asks **Import this batch?**, default **No**. API keys can be shared, so none of this applies
to them.

`import` bootstraps from another tool's files. Run it with no flags to pick from detected
accounts, or name the source:

```sh
ck auth import --source opencode --provider anthropic --id oauth:anthropic --json /path/to/auth.json
```

`--source` is one of `opencode | pi | gemini-cli | antigravity`. The provider's token URL and
client id come from the refresh adapter, not the file.

- **API keys:** an `apikey:<provider>` id imports a `{ "type": "api", "key": "..." }` entry
  as a static key; `--provider <key>` selects the entry from the `auth.json` map.
- **OAuth (`auth.json`):** `--provider <key>` selects one provider's
  `{ refresh, access, expires }` entry. Without it, `--json` must point at a single
  provider's object.
- **Google must be imported from `gemini-cli` or `antigravity`, not opencode.** A Google
  refresh token only refreshes against the OAuth client that minted it. `--source
  gemini-cli` reads `~/.gemini/oauth_creds.json`. `--source antigravity` reads
  `~/.config/opencode/antigravity-accounts.json` (`--provider` selects an account by email
  or index, default the active one) and is the source for an `antigravity:google` id. An
  opencode-minted Google token cannot be refreshed by either and fails closed to
  `needs_reauth`.
- **Claustrum tombstones are not importable.** An ownership marker is not credential
  material; import an actual login instead.
- `--replace` overwrites an existing id in any state (re-seal at version+1, reset to
  `active`) and keeps its handles. Without it, `import` is create-only. For a login of
  [another account](#vault-native-login-the-preferred-path) it asks first, as `ck auth login` does. Without a
  terminal, add `--replace-account`.
- `--account-id <id>` attaches non-secret account metadata; `--email` and `--org-name`
  require it; `--clear-identity` is exclusive with all three. A token-only
  `import --replace` keeps the existing identity, which assumes the replacement token
  belongs to the same account. After a re-login into a different account, run
  `ck auth set-identity <id> --account-id <id>`.

`ck auth set-identity <credential-id> --account-id <id> [--email <email>] [--org-name <name>]`
(or `--clear`) relabels a credential without replacing its token: it re-seals unchanged
material, keeps the lifecycle state, and bumps `record_version`.

### Put a static credential

For an API key, database connection string (DSN), opaque secret or session cookie,
run this at a terminal:

```sh
ck auth put
```

Pick the kind, name it, and paste the value at the hidden prompt. The value is not echoed
and never enters shell history, argv or a temporary file. Surrounding whitespace and
newlines are trimmed; an empty value asks again. API keys take a provider and optional
label (`daytona` or `daytona:work`, stored as `apikey:daytona[:work]`). Cookies ask for a
lowercase domain and account label (`cookie:example.com:work`). DSNs and opaque secrets
take a credential id with no required prefix.

For a provider known to `ck auth login`, the picker suggests that command, which checks
the key where the provider offers a check. By default it prints the command and exits
without storing; explicitly confirm to store unchecked. Signing and key encapsulation
(KEM) keys are generated with `ck auth mint-signing-key` and `ck auth mint-kem-key`;
OAuth uses `ck auth login`.

An existing id asks **Replace it?**, default **No**, before reading the value. Answering
Yes uses `--replace`, preserving existing capability handles so consumers can fetch the
new value without being issued new handles. You can also pass `--id` to skip the kind
and name prompts and paste only the value (`--kind` still defaults to `api_key`, except
cookie ids).

For scripts, keep `--id` and `--payload-file <path>` so the secret never appears in the
process list or shell history. `--payload-file -` reads the payload from stdin instead
of a file, with the same whitespace rules and the same 512 KiB cap. Key files and
stdin input lose surrounding whitespace. Cookie files, cookie stdin bytes, and cookies
entered in the hidden prompt keep their surrounding whitespace:

```sh
ck auth put --id apikey:openai --payload-file ~/.config/openai.key --kind api_key
```

On a fresh install, `ck setup` can create Broca's storage key and assign its category in one write:

```sh
ck auth put --id opaque:broca-deployment:<suffix> --kind opaque --generate-hex 32 --category broca-deployment
```

Replace `<suffix>` with the deployment key suffix (for example `1`). The vault CLI
stores 64 lowercase hex characters without printing the value. If the id exists, the
command refuses without changing the key or its categories. On other static puts,
repeat `--category` to replace the defaults at creation; change categories on an existing
record with `ck auth set-category`.

The ids `apikey:telegram-bot`, `apikey:discord-bot` and `apikey:slack-bot`, each with an
optional `:<label>`, hold a chat bot's tokens for Chat Bots. The command checks the form of each
token and stores them as the apps do. At a terminal it asks for each one. In a script, give a
Telegram or Discord token as it is, and Slack's three as one JSON object:

```sh
ck auth put --id apikey:telegram-bot:<label> --payload-file <file>
ck auth put --id apikey:slack-bot --payload-file <file>   # {"user_token":"xoxp-…","bot_token":"xoxb-…","app_token":"xapp-…"}
```

Inline `--payload` input is refused because command-line arguments can expose secrets.
Use a payload file (`-` for stdin) or `--generate-hex` for scripts, or omit both flags
at a terminal to enter the value in the hidden interactive prompt. File and stdin
payloads are limited to 512 KiB.
Every value-taking flag needs a following value; an incomplete flag is a usage error
before any write. Flag-looking filenames remain values: `--payload-file --replace`
reads the file named `--replace` and does not request replacement. To replace with that
file, supply a separate `--replace` option too.

For any `ck auth` verb, giving a single-value flag twice is a usage error before the
command accesses the vault. For example, `ck auth remove` refuses two `--id` flags.
Repeat a flag only when the verb's help says it is repeatable.

`put` is create-only. To rotate a static key in place, pass `--replace` (unconditional,
keeps handles) or `--expected-hash <hex>` (compare-and-set). A `cookie:<domain>:<label>` id
always creates a session-cookie record. A `github_app` deposit requires `--client-id`, the
App JWT issuer. Its id must be `github_app:<slug>`, where `<slug>` is the App's real
GitHub slug (and its bot login is `<slug>[bot]`). Deposit and every refresh check the
authenticated installations list before storing or minting. A wrong slug requires
re-depositing under the correct id; a missing or ambiguous installation also refuses.
If GitHub cannot be reached, deposit refuses rather than storing an unchecked App.

Run `ck auth verify-github-apps` to check every existing GitHub App record. It prints
the id, observed slug, and status, exits non-zero unless every record is `ok`, and
never writes or refreshes tokens. It opens the store read-only without a lease, so
the daemon can keep running. The check needs the operator master key and network
access to GitHub.

### A computer's own key for GitHub events

When Service Connections asks for its own GitHub relay key, the vault makes one on
this computer. It does not copy that key to other computers or include it in a
portable restore. Removing this computer from the account ends its own key.

Normally, use `ck account relay connect` and `disconnect` to manage the source.
Disconnecting switches it off for all computers of the account, and connecting on one of
them switches it on again. `ck auth list` can still show relay entries while the source is
off, but Service Connections can't read them until it is on again.

For support, use `ck auth relay-key github status` on the running vault, or
`github-apps` in place of `github`, with `--json` if a program reads it. Apart from
`status` there are `ensure` and `replace`. `ensure` asks the vault to look
and make its own key if needed. `replace` also ends its previous own key. `status`
reads what the vault already knows and makes no network call. A look waits at most
60 seconds and never asks for approval or prints the key. JSON output is one line;
it includes `credential_id` only for `own`, and `reason` only when there is no good
own key and the source is not off. `shared` says whether the vault has a shared key
for the current account.

| Exit | State or reason |
| --- | --- |
| `0` | `own`, `off` |
| `4` | `waiting`, `unreachable`, `limit` |
| `1` | `no_account`, `not_declared`, `not_connected`, `refused` |

The shared key remains while any active computer has no key of its own. Once each
has one, the vault waits 14 days from the newest own key, because a computer that
goes back to an older version needs the shared one again.
It doesn't wait if a computer was removed after the shared key was issued. An older
or offline computer can keep a shared key in use until it is updated or removed.

### GitHub bots on a new computer

Each Fonso can have its own GitHub bot. A new computer signs nothing for it. You
create the bot, install it, and allow it once on an approval card:

1. **Create.** Run `ck auth github-app create --agent <id>` and confirm on GitHub's
   page. The next section has the details.
2. **Install.** GitHub's install page opens. Choose the repositories the bot may use.
3. **Allow.** One approval card with all the bot's repositories appears on this computer
   and your phone. Allow it on either one. The bot works from then on.

An approval card needs the shared list of Fonsos and projects, which also names your
computers as one group. `create` checks this before it opens GitHub. If the list is
missing, it stops, makes nothing at GitHub and names the command: `ck projects log
enable`. Run it once, then run `create` again.

If the last lines of `create` say that GitHub's notices don't reach this computer, run
`ck account relay connect github-apps` once. Without it the bot can write, but it
doesn't see new comments, issues or pull requests.

A bot has at most one open card, and it always shows the current list:

- If the bot sees another repository, or no longer sees one, a new card with the new list
  replaces the old one.
- If nothing is left to ask, the card disappears on every device. This also happens when a
  repository is archived or taken off the App.
- If you allow the card, all its repositories get their permission. Repositories that
  appeared in the meantime come on a new card.
- If you say no, the vault doesn't ask for these repositories again. To be asked again,
  take the repository off the App on GitHub, wait until Service Connections has looked at
  the bot again, and then add it back.
- A card ends after 24 hours. That is not a no, and a new card appears.
- A yes that reaches this computer in time counts, also if the vault can use it only later,
  for example after an update or when Connected Devices is back.

If the vault can't reach Approvals to take a card back, it tries again every few seconds
until the card ends. An answer that you gave before the card disappeared still counts.
Archived repositories, repositories that the App can't see and repositories of another
Fonso never come on the card.

Earlier versions filed one card for each repository. When a vault with such open cards is
updated, each bot keeps its newest card and its other cards disappear.

Bot permissions come only from approved cards. An older vault that still has
signed bot permissions does not use them: approve a card for every bot and
repository that should keep access. If an App was saved by hand and has no
recorded Fonso, create an App for the Fonso with `ck auth github-app create`.
Revoke a bot’s permission on the Permissions page.

### Create a GitHub App for a Fonso

Run `ck auth github-app create --agent <id>` on the computer running the vault.
The Fonso must be live in Agents and Projects to create a new App.
If the safety level wants a check for access changes, the command asks "Verify it's you"
before it opens GitHub. At Locked the check is refused, and the command stops with nothing
created. The vault remembers a yes for this Fonso for up to an hour, in memory only, and
uses it once. After a longer pause or a restart of the vault it asks again when the App
is saved. Approve the creation in a browser on that computer. Add `--org <login>` to
create the App in an organization. The default name uses the Fonso's display
name with `-alfonso` appended (for example, `striatum-alfonso`). If the display
name has no ASCII letters or digits, the default is `alfonso-bot-` followed by
four random lowercase hex digits. In the terminal, `--name <name>` overrides
the default. You can also edit the suggested name on GitHub's page.

The vault keeps the App key. Creation also gives Service Connections an exact
`policy_token` grant on the new `github_app:<slug>` credential, so it can mint
limited GitHub tokens for the bot. After creation, the command opens GitHub's install
page and waits for GitHub to confirm the installation. `--no-browser` prints
the creation link and the install link without opening them. Choose **Only select repositories** when
installing. The App is hidden from other modules until this step finishes;
`ck auth list` shows it as **waiting for install**. The command waits five minutes. If you
install the App later, the running vault notices it by itself: it looks every minute in the
first hour after the creation, every ten minutes in the first day and every hour in the first
week. After that it looks once at each start. A start also finds an installed App whose Fonso
has no GitHub identity yet, and records it. To check at once, run
`ck auth github-app create --agent <id> --continue <slug>` with the slug shown by
`ck auth list`. This finishes installation or retries the identity write only for
the saved App with that exact slug. If the vault has no such bot for this Fonso,
nothing is created at GitHub. Do not combine `--continue` with `--org`, `--name`
or `--no-relay`. Both the vault and the command try again to record the Fonso's
GitHub identity if Agents and Projects isn't reachable. A failure there does not
undo the installation.

A new App can take the place of the Fonso's earlier one, for example after you removed
its key or deleted it at GitHub. Before the browser opens, the command says whose place
the new bot takes. It refuses, with nothing created at GitHub, if:

- the vault still has the earlier App: remove it first with
  `ck auth remove --id github_app:<slug>`;
- the Fonso lives on another computer, is moving, or its place isn't known yet;
- a person set a `user_token` identity for the Fonso, which the vault never replaces;
- Agents and Projects is too old for a conditional replacement: run `ck upgrade`.

The vault checks this again when it records the new identity, and replaces only the App
it just read there.

Removing a bot's key leaves the Fonso without a bot: the running vault also clears the
App's identity in Agents and Projects if the Fonso lives on this computer. A removal while
the vault is stopped does not clear it; the next `create` replaces it.

With `--no-relay` (or when the account cannot use the relay), the App is created
without webhook delivery to this vault.

If create loses its daemon reply and reports that the App may be saved, check
`ck auth list`. Do not resubmit the manifest code. If the App is listed, re-run
with `--continue <slug>` to finish installing it. For a transient failure
registering the relay slot, use `ck auth github-app relay-retry --slug <slug>`.
Relay retry never opens another slot. If registration fails permanently (for
example, the slot expired or belongs to another App), the App stays installed,
without webhook delivery. Re-running creation does not repair the relay slot.

Use `ck auth github-app rotate-webhook-secret --slug <slug>` to change the
webhook secret on the relay and then on GitHub. If interrupted, rerun rotation
instead of relay retry: it resumes with the same candidate. The old secret's
10-minute grace period starts when the relay first accepts the candidate. A
repeated `PUT` is not guaranteed to preserve that grace period.

#### For an app: `create --json`

An app can run `ck auth github-app create --agent <id> [--org <login>] --json` and show the
steps itself. For Continue, run `ck auth github-app create --agent <id> --continue <slug> --json`
with the saved slug, without `--org`. No other flag of `create` works together with
`--json`. The command writes one JSON object per line to stdout, each as soon as the
step happens, and nothing else:

| Line | Meaning |
| --- | --- |
| `open` with `step: "create"` | Open `url` in a browser on this computer. The page can be opened again until GitHub sends the browser back, for at most five minutes. `sensitive: true`: don't show, log or save the link. `replaces` is there only if the new bot takes the place of an earlier one: that bot's slug, or `true` if it has no valid slug. |
| `created` | The vault has saved the App. `slug` identifies it. `name` is only the name that the form suggested; the person can change it on GitHub. |
| `open` with `step: "install"` | Open GitHub's install page. |
| `installed` | GitHub confirmed the installation. This gives no permission to write in a repository. |
| `done` | The last line, with exit code 0. `notices` is `true` if this computer has the connection for GitHub's notices, `false` if it is missing or not active, and `null` if that isn't known. `notice_issue: "no_relay"` means that the App was made without a destination for notices. |
| `refused` | The last line, with another exit code. `code` is for the app, `message` is a fixed sentence. |

What a `refused` line means for the bot; the first row that fits counts:

| The run had | State |
| --- | --- |
| the code `github_app_unsaved` | The App exists at GitHub, but not in the vault. `slug` names it if GitHub said it. |
| the code `not_found` | The App was removed from the vault during the run, or `--continue` found no App with that slug for the Fonso. |
| a `slug` on the `refused` line | The App is saved here. Use `--continue` with this slug to go on without starting a new App. |
| an `open` line for `create` | The App may exist at GitHub. Check there and in `ck auth list` first. |
| no line before | This run didn't open GitHub. An App from an earlier run may still exist. |

The command opens no browser, copies nothing and reads no input; a closed stdin doesn't stop
it. "Verify it's you" works as in the terminal. The wait for the installation lasts 30
minutes and then ends with `install_not_finished`; the App stays saved. The exit codes are
those of the command without `--json`. If a write to stdout fails, the command ends with exit
code 1 and asks the vault for nothing more. If it ends without a last line, the outcome isn't
known: check `ck auth list` and GitHub before you start again. A flag that `ck auth` doesn't
know, or one with a value given twice, is refused on stderr only.

The [v1 samples](../crates/credentials-module/tests/fixtures/github-bot-create-json-v1/README.md)
show the outcomes and list the codes. The
[v1.1 samples](../crates/credentials-module/tests/fixtures/github-bot-create-json-v1.1/README.md)
also show the outcomes for `--continue`.

For a saved bot's notices, an app can run `ck auth github-app relay-retry --slug <slug> --json`.
It prints exactly one JSON line: `done` with the slug on success, or `refused` with a code
and a fixed message on failure. Exit codes are the same as without `--json`. The
[relay retry samples](../crates/credentials-module/tests/fixtures/github-bot-relay-retry-json-v1/README.md)
show examples. A missing `--slug` or an invalid slug returns `invalid_params` on stdout;
an unknown flag or a flag without its value is refused on stderr before the command starts.

### Fonso secrets: keys a Fonso uses without seeing them

Fonso secrets are a separate record kind that no credential id, handle, credential grant
or transfer can reach. On a Fonso's behalf, AFT asks the vault to *use* an API key,
and Cerebellum asks to *use* a login. The vault hands back the key with the header,
query or JSON-pointer location to put it in, or the username, password and time-based
one-time code (TOTP) for a login. The vault releases material scoped to a Fonso only
to those two senders, and only under a secret grant approved on a paired phone or in the
Alfonso app. Basal flows can also use secrets under an approved grant tied to the flow's
version, code and installation, rather than a Fonso's scope.
Phone operations need two switches, member mapping and the phone gate. Both are on unless
you turned one off. `ck auth secret phone-gate status` prints both. To turn one back on, run
`ck auth federation mapping on` or `ck auth secret phone-gate on`. See
[Switches the vault turns on by itself](#switches-the-vault-turns-on-by-itself).

Phone key registration, secret approvals (Fonso and flow), secret deletion, replacing a
saved secret's value and manifest approvals require a verified production build of the
phone app. A simulator or development build receives `phone_not_attested` (permanent),
even if the phone's key was registered before. Nothing is written and no audit row is added. Listing,
home discovery and deposits that create a new secret do not grant access and do not need
that build mark.
Use the production app through Callosum, which verifies the build (Apple App Attest
for the iPhone app today; an Android app needs Callosum's Android attestation), with
daemon 0.49.0 or newer, then open a new phone route. The vault advertises `peer-build/v1` so the
daemon can stamp `peer_build: "production"` on that route. A route opened before
the verified session must be reopened; registering a key or editing a permissions
file cannot supply the mark. If the production app still gets this refusal,
check Callosum's attestation and daemon version rather than retrying the signature.
An invalid present `peer_build` value produces a warning at bind and is treated
as unmarked.

The Alfonso Desktop on another computer that is paired with this one can change this vault's
sign-ins, keys and secrets, too. It has no build mark, and the vault doesn't ask for one: its
person verifies every change there instead. The audit actor of such a change is
`operator_device:fed-app:<fingerprint>`, for a phone `operator_device:fed-phone:<fingerprint>`.
If the vault answers `approval_unavailable`, look at the reason:

- `no_key`: Connected Devices on this computer has no approval key of that desktop app yet, so
  the question can't be asked there. Until it has one, make the change on this computer or on
  the phone.
- `not_connected`: Alfonso isn't connected on the other computer. Open it there and try again.

Nothing was changed in either case.

Immediately after deploy, open the real phone's route and check the vault log
for `phone route bound` with `production_build=true`. The info line includes only
the route channel and production-build boolean, never the phone fingerprint. A
simulator, development build or route without the daemon's production-build
attestation logs `production_build=false`. This lets the operator confirm
production-build attestation before trying an approval.

```sh
ck auth secret put ops-github --kind api-key --host api.github.com \
  --path-prefix /repos --location header:X-Api-Key --material-file ~/.config/gh.key
ck auth secret put ops-nas --kind api-key --host nas.home.example:8443 \
  --material-file ~/.config/nas.key
ck auth secret put ops-board --kind site-login --origin https://board.example.com \
  --material-file ~/.config/board.login
ck auth secret list
ck auth secret grants
ck auth secret revoke --grant-id <grant-id>
ck auth secret delete ops-github
```

**Material never comes from a flag.** On macOS and Linux `--material-file` must be mode
`0600`. Windows accepts any file and, after saving, says when other accounts can read it. Its
content is the deposit plaintext: the key bytes for an API key, or three lines (username,
password, optional `otpauth://totp/...`) for a login — the same layout a phone deposit
carries, checked by the same validator. Without the flag, `put` prompts on stdin instead.
A refusal names the path and the rule that failed and never echoes the content, an error
message or the audit payload.

`--location` defaults to `authorization_bearer`. It is scope metadata, not a target: it
tells the sending module where to put the key (`authorization_bearer`, `header:<name>`,
`query:<name>`, `json_pointer:<pointer>`) and it takes no part in matching the call.

**How long a question waits.** A worker's question about an API key or a login stays open for 24
hours, and "once" then ends 10 minutes after the yes. A Fonso's own question, which also offers
to allow the secret for longer, stays open for 10 minutes: the hour of its choice "For an hour"
begins with the card. Questions for SSH, `sudo`, a saved key for a program, and the deletion
of a secret end after 10 minutes too. Before [the move to fleet permissions](#switching-secret-permissions), Agent Foundational Toolkit
shows the card. Its questions stay open for a day only if it declares `secret-card-day/v1`.

One conversation can have 8 open questions, and the vault 256. After the move the vault takes
back the oldest one that no program has asked for during 30 seconds when a new one comes. Before
the move it refuses the new one with `pending_limit` until one is answered or ends.

Names are 1 to 64 bytes of `A-Z a-z 0-9 . _ -`, starting with a letter or digit.
`put` is **create-only**: a second `put` of a name is refused, whether the existing row
is active or `corrupt`. To change a readable key, [edit it](#edit-a-saved-key-or-login).
To replace a corrupt record, delete it before saving it again. Deleting is a separate
audited act that also removes the record's grants and its pending approval requests.

`put`, `delete` and a plain-ID `revoke` are ordinary operator writes: through the master-key admin MAC
when the daemon is running (`admin.secret_put`, `admin.secret_delete`,
`admin.secret_revoke_grant`) and under the single-writer lease when it is stopped.

`list` shows permissions under each saved key. `grants` shows one row per permission,
including automations and SSH signing. Both ask the running vault for the same permissions
as the Secrets page in the Alfonso app. The first field of an ordinary `grants` row is the id
for `revoke`.
On a checked shared row, `live` means access works, `held` means it is paused, `removed` means it
has ended and `unconfirmed` means the other computer hasn't given a recent answer, or that the
permission hasn't arrived there or didn't count. If the same Fonso has a `live` one for the same
key on that computer, a row that the computer doesn't have is left out.
`computer=` marks another computer's permission, not access to a local key of the same
name. Its copyable id is followed by the computer's name in parentheses when known; names
may be shared by multiple computers, so use the id to tell them apart. `removing=true` means
the permission is being revoked and access may still work there.

Both `ck auth secret list` and `ck auth secret grants` can show separate remote reports with
a computer, a holder and an unknown signer. For these reports, `live` means the target reports
the grant as applied; this vault has not verified it's serving now. That is still true while
removal is in progress. A row can disappear even while the target is offline and still has the
grant. Disappearance does not prove that the target stopped serving. An empty set of remote
reports does not mean no other computer has access.

Check the computer, name, holder and allowed actions. To revoke the permission, run
`ck auth secret revoke --grant-id <reference>` with the entire
`shown:<fingerprint>:<grant-id>:<digest>` reference from the row.
Submitting that exact reference is your choice; there is no extra confirmation prompt. This form
needs the running vault, and there is no plain-ID or offline fallback. A row whose removal has started
does not show a reference. A successful command means that removal has started (or was already
in progress), not that the other computer stopped serving. If the vault replies that the report
was not found or couldn't be checked, this attempt started nothing. If the reply is lost after
the write is handed off, removal may have started; check the list or audit before retrying.

`list` and `grants` do not take the writer lease. Before the switch to shared permissions, both can
read local grants with the vault stopped. If shared permissions are unavailable, `grants`
reports that and exits unsuccessfully. `list` warns and shows the saved items without
permissions. On a store that predates saved keys for Fonsos, both print `no Fonso secret tables yet`
and exit 0.

`list` also prints each registered phone's keys as `current as of <time>`, `superseded` or
`unobserved`. That is the **last observed** pairing — when a lookup saw a different pairing,
or the device absent, the keys read `superseded` — and never a validity checked now, because
the permission lookup does not refresh phone pairing observations.

Before removing a lost computer from your account, use `ck auth secret copies-check
--fingerprint <hex>` on a running, unlocked vault that is paired to it. When the
account confirms removal, use `ck auth secret copies --check <id>` on that same vault
to see which keys and passwords to change. Change them or end the sign-in at the
provider, not just in the vault. Removal does not erase copies. The check lasts at
most an hour, never prompts to unlock the vault or key store, and may miss keys or
passwords even when it lists none. Check other computers too.

### Edit a saved key or login

You can change a saved API key's websites, a login's origins, or the value of either
without deleting it. A saved `sudo` password can take a new value only, on the computer
where it works. Edit from the terminal, the Alfonso app on this computer, or a supported
paired phone app, not from a paired desktop. A phone needs a verified production build to
replace the value.

A new value keeps the key's existing permissions, including for automations. Adding a
website doesn't give an existing permission or open approval access to it. Removing a
website takes it out of those permissions for good, even if you add it again later.
A permission ends if none of its reviewed websites remain. An open approval based on a
removed rule is taken back; a late answer has no effect.

An edit that makes a change always asks **Verify it's you**, even at the lowest safety
level. Check the key name and each added website, including its port and path. The question
never shows the value. For a synced key it says, "Fonsos on other computers may have to ask
again." If the vault can't verify the key's history after syncing, the question says that
Fonsos have to ask again here too. If the key changed while you were reviewing it, list it
again before retrying. If it is waiting for a replacement from another computer, wait for
the replacement before editing it.

The terminal command needs the running vault; it doesn't work with the vault stopped.
Use `ck auth secret edit --name <name>` with one or more of these options:

- For an API key: `--add-host RULE` and `--remove-host RULE`. Write a rule as
  `<host>[:<port>][<path_prefix>]`, with brackets around an IPv6 address. No path means
  every path on that host and port.
- For a site login: `--add-origin ORIGIN` and `--remove-origin ORIGIN`.
- To replace the value: `--new-value`. Enter it at the prompt, as with `ck auth secret put`;
  never give the value as an argument. For a site login, a field you leave empty stays as it
  is, so you can change just the password. To take its codes away, delete the login and save
  it again.

Repeat or combine the website options for that kind of secret, and add `--new-value` if
you want both changes at once. For a removal, copy the full rule or origin from
`ck auth secret list`, without `rule=`, `origin=` or `(every path)`. If the removal doesn't
match exactly one listed entry, nothing changes and the command prints the current rules.
All other entries stay as they are. The command reads the current list and revision itself
and prints the updated list without the value.

```sh
ck auth secret edit --name ops-github --remove-host api.github.com/repos \
  --add-host api.github.com/reports --new-value
ck auth secret edit --name ops-board --add-origin https://board-alt.example.com
```

Only when adding the first website to a programs-only key can you set `--location`, as
with `put`. If you omit it for that first website, the command uses the bearer header. A key
that already has a website keeps its location. Adding the first website keeps the key's
program places on this computer; on other computers, programs have to be allowed again.
An edit can't remove the last website. If you need the API key without a website, save it
under a new name with `--programs-only` instead.

### Approve one destination per automation and saved API key

A new approval for an automation that asks for a saved API key by name allows one HTTPS
destination on port 443: the requested host and path prefix, with the requested HTTP
methods. For example, approving `GET /reports` allows `GET /reports/monthly` on that host,
not `/reports2` or `POST /reports`. The approval doesn't include the key's other websites,
and existing permissions keep what they covered.

An automation that needs two destinations with the same key value needs two saved keys,
one for each destination. Requesting another destination or set of methods under the same
name doesn't add a second permission. Once approved, it replaces the previous permission
for that automation on the asking computer.

### Give a saved key to a program on this computer

An API key for a Fonso can have websites, programs, or both. To save one without a website,
use `ck auth secret put --programs-only` (optionally with `--this-computer-only`) and omit
website flags. The value must be one line of UTF-8, between 1 and 1,024 bytes with no control
characters. A website key can have program places too, but its value must meet that same rule
to add a place or use it for a run. Removing or confirming a place doesn't change any website
permission. See [Edit a saved key or login](#edit-a-saved-key-or-login) to add a first website
without removing the places on this computer.

On the computer that has the program, use:

```sh
ck auth secret program add backup-key /opt/homebrew/bin/restic
ck auth secret program list backup-key
ck auth secret program confirm backup-key /opt/homebrew/bin/restic
ck auth secret program remove backup-key /opt/homebrew/bin/restic
```

The list shows the path you chose, the file it resolved to when you confirmed it, and the last
state: `ok`, `changed`, `missing` or `refused`. A running vault refreshes the state in the
background; list again to see the result. A stopped vault only shows the last reading. A new
file after an update, or a link that now points to a different file even with the same bytes,
must be confirmed before a run can ask for the key. `ok` means the file matches the
confirmation and meets the file rule; it doesn't tell you what the program will do with the key.

Add and confirm need the running vault and ask **Verify it's you** even at Open. Check the key,
the entire chosen path, the resolved path if shown, and the computer. If the file changed during
the question, look again. If the question is too long, choose a shorter path; for a confirm,
remove the old place and add the shorter one. List and remove work with the vault stopped. On a
paired phone you can confirm or remove a place, not add one; a paired desktop can only list.

Every run asks for **Allow once**. Review the program paths, each argument and the folder.
Changing only the websites leaves open requests and unused approvals for program runs on
this computer in place. Changing the value ends them, so the program must ask again.
Code Tools asks with `secret.use` and `use: "program_input"` and gives the program the key on
standard input, not in an argument. CortexKit can't check what the program does with it. If you
stop the run before the key is released, Code Tools can send `secret.cancel` with the same
`start_id` and `stamp`. This closes the open request or unused approval (`cancelled`); a repeat
reports `not_open`. The cancelled start can't use the key (`start_used`). Cancellation doesn't
recall a value already released. A new run needs a fresh start and a new question.
The vault files nothing unless Approvals and at least one connected app support this
card. Update Approvals and the app where you answer requests before trying the run again.

Places are only for this computer. They don't sync, even when the key itself syncs. A key
without a website waits for older paired vaults to update before it syncs to them. You can list
and remove places with `secret.local_programs` off (`ck auth secret local-programs off`); the
switch blocks adding and confirming places, creating program-only keys, and approving or
releasing a key for a run. Runs aren't supported on Windows or forwarded
to a secret home on another computer. A forwarded vault whose home is elsewhere lets you list
and remove leftover places from the terminal only. See the [wire contract](wire-contract-v1.md#program-input).

### Delete a saved password for another computer

On the Secrets page in a compatible app, find the saved password, such as `sudo`, under the
computer it was saved for. The vault showing the entry must be reachable; the
password's computer can be offline. This works with either secret permissions
mode, `forwarded` or `fleet`, from the trusted desktop, an attested paired phone
or a paired desktop. The app offers the action only when the listing computer's
vault entry in Connected Devices offers `secret.delete` and advertises
`secret-delete-elsewhere/v1`. An older app, vault or transport may not offer it.
If the entry says the vault needs an update, update it and refresh the list before
reviewing again. If the entry changed, refresh it; do not try a name-only delete
instead. The same name can be a different password on this computer.

Check both the password and the computer in "Verify it's you", for example:
"Delete all synced copies of the saved password sudo for Birch?" If the name
isn't unique, the question also shows the full computer id. If the app can't
get a safe, usable name, it shows the full id alone. Approve only when it names
the intended computer. Confirm in the paired app or on the computer showing
the list. Another vault's signing key cannot stand in for the paired app.

The deletion removes only the reviewed copies. A same-named password for another
computer keeps its value and permissions. This doesn't change your operating system
password. When sync delivers the deletion, the unchanged version and its permissions
are removed. If you saved a newer password on the other computer while it was
offline, that newer version survives and may show up in the list again. If sync
is off on the listing vault, its copies go at once and the deletion notes wait
until sync is on again. A successful answer doesn't promise delivery to an
unpaired computer. See the [app contract](wire-contract-v1.md#deleting-a-password-saved-on-another-computer)
for the requests and refusals.

### Secret home: which vault holds the Fonso secrets

This section is about vaults whose secret permissions are still `forwarded`. After
[the move to `fleet`](#switching-secret-permissions) each vault uses its own copies. The
setting below then no longer counts, even if it still names another computer: a secret can be
saved, approved and deleted on every computer.

One vault holds every Fonso secret, every grant and every flow grant for the account.
Other computers hold none. Each vault names that vault once:

```sh
ck auth secret home show     # secrets.home_member <value> + role <role>
ck auth secret home set self               # this vault is the home
ck auth secret home set fed-computer:<fp>  # another member's vault is the home
ck auth secret home unset                  # back to serving locally
```

`show` reads the store without the daemon or the lease. The stored value is
`self`, a member id, or unset; the role is what that value resolves to with the live
federation self id: `single` (unset: served locally, exactly as before), `home`, `remote`,
or the refusal a secret op would answer when the setting is unusable
(`remote_setup_incomplete`, `store_error`). On a remote-role vault nothing local is
created: phone operations and `ck auth secret put` refuse
`secret_home_elsewhere/permanent: remedy_member=<home id>`, so a stray phone profile
cannot split the Secrets page. Check permissions on the home computer. `delete` and
`revoke` stay available to clean up leftover local state.

`set <member-id>` needs the running daemon. A member id equal to this vault's live self
id is stored as `self` without a pairing lookup; any other member is checked against
callosum's pairing first, the same way `ck auth federation self` checks the self member.
A member callosum does not
know is refused `member_not_paired`, and a lookup that fails is refused
`callosum_unavailable`; an id is never stored unchecked. `set self` and `unset` are local
writes and run offline. Setting another member is refused while this vault still holds
any Fonso secret, grant, flow grant or pending request — the refusal names the counts
(`secret_home_not_empty/permanent: agent_secrets=<n> grants=<n> flow_grants=<n>
pending_requests=<n>; delete the secrets on this vault before naming another member as the
home`). Delete the secrets first, which also removes their grants and pending requests;
a concurrent put either commits first and is counted, or runs after the set and is itself
refused `secret_home_elsewhere`.

A member computer forwards only with the home's permission. On the home, grant it a
selector-free forwarding grant:

```sh
ck auth member grant --member fed-computer:<fp> --operation secret_use
```

Like `transfer_deliver`, `secret_use` takes no `--id` or `--category`: an exact or
category selector is refused. The grant records the member's current pairing id and counts
only while that pairing lasts, so after a re-pair the member's forwarded calls refuse
with the uniform `not_found` until the grant is made again. Revoking the grant, or
re-pairing, makes a retry with the same nonce fail with `not_found`. The grant needs the running daemon (it asks callosum for
the pairing); revocation needs no lookup.

### Switching secret permissions

The secrets switch moves a vault's secret permissions from the vault holding
the secrets, which other computers forward to, to device-signed records every
computer applies (`fleet`). It is one-way.

**Most vaults move by themselves.** A vault that has no old secret permission takes
nothing away from anybody, so the running vault moves it without a command and without a
card. It waits until:

- no secret permission from before the move is left, no secret request is open (one can wait
  for a day), and no switch by command is in progress;
- GitHub bots get their permissions from approval cards (a new vault starts that way);
- `secrets_sync` is on;
- Agents and Projects has named your group of computers, and Connected Devices has
  delivered the group's records to this vault once. A single computer has such a group
  too, once CortexKit setup has made it the first computer;
- Approvals can show the new cards;
- Agent Foundational Toolkit, and Browser and Computer Use if it is installed, can wait for a card that
  the vault files itself. An older one can't, and then every first use of a saved key
  would fail. Update CortexKit; the vault finds the update by itself;
- at least one app answers your cards, and every app that did so in the last 30 days can
  show the vault's new cards. Update Alfonso on this computer and on your phone, and
  remove a phone or computer that you no longer use;
- every paired computer has received what this vault sent it;
- the computer that holds the secrets has moved, if that is another one
  (`ck auth secret home show`).

The vault looks again after each change in its store and every five minutes. It writes
one log line when what it lacks changes, also while a temporary permission or an open
request still has to end, one when it moves, and an audit row `secret_permission_switch` with
`secret-permissions|automatic|<run id>`. A switch by command writes
`secret-permissions|operator|<run id>`.

`ck auth status` and `ck auth secret switch status` explain why a vault has not moved.
If the live check finds no blockers, they say it checks again automatically every five
minutes, without asking you to run a command. If the check cannot complete, they say
readiness could not be checked and give the reason. A known blocker is still named.

**A vault with old permissions does not move by itself**, because they would stop until
you approve them again. Decide when that suits you, then switch each such computer with
one command, in one sitting, at that computer:

1. **The vault holding the secrets first** (role `single` or `home` in
   `ck auth secret home show`). Each other computer refuses `home_not_switched`
   until the holder reports `fleet`: check with
   `ck auth secret switch status`, which lists each paired vault's mode from
   its verified sync key entry.
2. **Dry run.** `ck auth secret switch dry-run` runs the readiness checks and
   lists each permission the switch re-approves or retires, and the one card it
   leaves. It writes nothing.
3. **Confirm the readers.** The vault cannot see these installed readers, so
   you confirm each one after checking it is in place, by passing
   `--confirm-reader <id>` once per id; `ck auth help secret switch dry-run`
   lists them. A missing one refuses `readers_unconfirmed` and names it with
   what to check.
4. **Start.** `ck auth secret switch start --confirm-reader <id>...` shows the
   dry-run plan and asks before anything changes. Without a terminal it
   refuses unless `--yes` is given, after you have read the dry run.

Between the switch and your answer to its card, every permission the plan lists
fails (when this was written, the five permissions on the vault holding the
secrets). The switch retires them at
once; each next use asks anew, and each comes back when you approve the
re-approval card Approvals files for it (one card for up to 32). A permission
the dry run shows as unmappable is retired without a card; approve it again
when it is next asked for. If the card is declined or expires, those
permissions stay retired until asked for again. Run
`ck auth secret switch status` to see the card's state and catch-up.

After the switch, a device whose approval key this vault sees for the first time can answer
requests that were already waiting. So can Alfonso on this computer when it registers again, for
example after the computer came from another account. Another device that was removed and paired
again can't: signing
such a request gets `pairing_revoked` and ends the request, so ask for the secret again and
answer the new card.

**After this computer joins another group**, Fonsos and automations can't use saved keys until
you answer the card "Keep these permissions?", the same one that is about the bots. The
permissions from before the join stay in the vault but don't count in the new group; if the
computer goes back to its former group before you answer, the card disappears and they count
again. After a no, a key is asked for again when a Fonso next needs it. An "allow for an hour"
isn't on the card. You have 14 days from the first card. If no card can appear, because this
computer isn't connected, isn't in your account or has no Approvals, the vault waits and asks
later.

### Operator-terminal signing keys

For machine account authentication from the operator's own terminal, generate a
dedicated Ed25519 key inside the vault and opt it into the admin signing path:

```sh
ck auth mint-signing-key --id signing:account-machine:1 --operator-sign
ck auth sign --id signing:account-machine:1 --payload-file challenge.bin
# Or pipe exact challenge bytes to: ck auth sign --id signing:account-machine:1 --payload-file -
```

The private key never leaves the vault in plaintext. `--operator-sign` seals the
permission with the key and implies `--audit-each-signature`. Every operator
signature commits a chained `sign` audit row with the payload's plain SHA-256 before
signing; an audit failure returns no signature. Signed bytes are published with the
signature, so anyone can compare their SHA-256 with the row. Only the hash is audited,
not the challenge bytes. The actor is `route-admin` online and `offline-cli` offline.

`sign` uses the same operator master-key authentication as other `ck auth` admin
commands, or the offline single-writer lease when the daemon is stopped. It needs
no capability handle or enrollment token. By default, success prints exactly one
JSON line with `key_id`, `public_key_hex`, and `signature_hex` (128 lowercase hex
characters), in that order. Pass `--audit-seq` to add `audit_seq` as the first
field, so a script can find the matching row in `ck auth audit`. The vault writes
the audit row whether or not the flag is passed.
Refusal exits 1 and prints no signature. The 64 KiB decoded payload cap and
exact-byte signing apply to both files and stdin.

Keys minted without `--operator-sign` cannot use this path. Operator signing lets
any operator script sign any bytes with this key, and each signature is audited.
Don't enable it on a key whose signatures need a separate approval, such as the
root keys `signing:cortexkit-root:1` and `signing:gh-manifest-root:1`; it would
then sign without that approval. Replacement is a fresh key and requires `--operator-sign` again.
Older binaries can read the sealed record but drop operator permission if they
rewrite it. Consumer bus signing, grants and capability handles otherwise retain
their existing behavior.

### A login that lives on another computer

A shared login has one home, the computer that holds it. Sign in there. If the provider
allows renewal, only that computer renews the login.
On the other computers, `ck auth login`, `ck auth put` and `ck auth import` refuse its id
before they open a browser or ask for a code or a key:

```
error: The login oauth:anthropic lives on Mac Studio. To sign in to it again, run this on Mac Studio: ck auth login --provider anthropic --id oauth:anthropic --replace
You can save another account on this computer under another name, for example oauth:anthropic:work: ck auth login --provider anthropic --id oauth:anthropic:work
```

For a copy that somebody added with `ck auth remote add`, a third line names
`ck auth remote remove --id <id>`. An automatic copy can't be removed that way. The picker of
`ck auth login` shows such a login as "on Mac Studio"; choosing it gives the same answer, and
another account can be added beside it.

When the login ends on its home, `ck auth status` and `ck auth list` on the other computers
say so in one line with the command to run there:

```
needs re-login: oauth:anthropic on Mac Studio. To sign in to it again, run this on Mac Studio: ck auth login --provider anthropic --id oauth:anthropic --replace
```

The other computers stay healthy: the home reports the fault. An automatic copy learns from
the home's login list, within seconds while both are on, that the login ended or works again.
A program that asks for a token there can learn it earlier. A copy that was added by hand
learns both only when a program next asks for its token.

When a computer is no longer paired, the shared copies of its logins go. For 90 days,
`ck auth status` names them, the computer, and the command to sign in to each one here. The
line goes as soon as the login is back, signed in here or shared by another computer. Alfonso
can offer the same, because `connectors.list` names them too.

Two computers can each have a login of their own under the same name, for example because the
person signed in on the second one before pairing it. Each keeps its own and doesn't use the
other's. `ck auth status` says so on both:

```
oauth:anthropic: a login of this name exists on Mac Studio too and isn't used here. With the same account on both, nothing is missing. To have both logins, sign in to one of them under another name.
```

To have both on both computers, choose one of the two and sign in to its account again under
another name, on the computer it is on: `ck auth login --provider anthropic --id
oauth:anthropic:work`. Then remove the one with the old name there. The line isn't shown when
the vault knows that both are the same account and the login here works. If it needs a new
sign-in, the line comes back: the other computer may have a working one.

The vault reads the computers' names from Connected Devices about once an hour while it holds
a shared copy or names a login as above, and keeps them in its store. A computer whose name it doesn't know is "another
of your computers".

### Which providers rotate refresh tokens

Whether a second holder of the same login is a hazard depends on the provider, not on the
arrangement. Read the adapter's refresh-token handling:

```
ROTATES  -> one custodian only; a second holder is a live revocation hazard
OMITS    -> a second holder is redundancy, not a race
```

Refreshing Anthropic logins rotate and revoke the whole token family when a rotated-away
refresh token is presented, so keep one custodian. Google's installed-app OAuth omits the
refresh token from the response and the old one stays valid (`antigravity.rs` keeps the
stored token when the response omits one). xAI rotates but does not revoke the predecessor.

Refreshing Claude subscription logins can still be revoked by the provider roughly a month
after sign-in, independent of how often they refresh. The vault discovers this as
`invalid_grant` and latches `needs_reauth`. Sign in again to repair it; `ck auth reactivate`
does not repair a revoked token. Long-lived Claude logins do not refresh: follow the
[end date in the inventory](#claude-sign-in-again-before-the-token-ends) instead.

**Hosted MCP connectors.** Run `ck auth login --provider <name>` and approve in
the browser, or select the connector in the desktop sign-in picker. The names
are `notion`, `linear`, `atlassian`, `canva`, `stripe`, `vercel`, `figma` and
`supabase`. The vault registers the OAuth client for you, including handling the
client secret for Figma and Supabase. Use a labeled id such as
`--id oauth:notion:work` for an additional account. If the provider revokes the
refresh token, sign in again with `--replace`.

**Other remote MCP servers.** Choose **MCP server** in the desktop sign-in
picker, or run `ck auth login --provider mcp --resource <server-url>`. Use the
full server URL, including its path. HTTPS is supported on public and private
networks; plain HTTP is only for a server and endpoints on loopback. The server
must advertise PKCE S256. It must also let the vault present itself: either it accepts
the address of CortexKit's public client file as the client id
(`client_id_metadata_document_supported`), or it registers public clients on request
(`registration_endpoint`). If another server on the same host already uses the default id, pass a
different id such as `--id oauth:mcp:work`. To sign in again to the same server under the same id,
pass `--replace` and the original URL. `ck auth list --json` shows the exact URL
as `resource` for both generic and built-in MCP logins. Service Connections uses
that value to match the server, not just its host.

A server may name itself by its whole host, such as `https://mcp.example.com` for
`https://mcp.example.com/mcp`. The vault signs in with that name and goes on showing the
URL you entered. A server that names another host, port or path is refused.

"This service only lets in programs it has approved, and CortexKit isn't one of them yet."
means that the service refused to register CortexKit; the HTTP status follows the message.
Trying again doesn't help. The service has to approve CortexKit first.

If you read "The sign-in page belongs to another service than the server you entered.
Nothing was sent.", the server tried to use another service's sign-in page. A hostile
server does this to get into your account at that service. The vault has sent it nothing.
Check the server's address, and don't use the server if you don't know who runs it. If you
do know them, tell them that their sign-in page must be on their own site, or that their
server must name itself in the reply (`iss`, RFC 9207).

When the server refuses a tool because a permission is missing, add it to the same
sign-in. Repeat `--scope` for each permission the server named:

```sh
ck auth login --provider mcp --resource https://mcp.example.com/mcp --replace \
  --scope workers:write
```

The vault asks for what the sign-in has already, together with the new permissions.
On the server's page, check that the new ones are ticked. If the new sign-in lacks a
permission that the old one had, `ck auth` prints which ones, exits with
`scope_not_granted`, and the old sign-in goes on working. If only a new permission is
missing, the sign-in is saved. Without `--scope`, a repeated sign-in may end with fewer
permissions. This works while the CortexKit service is running. `--scope` isn't
available for the built-in connectors above, which request fixed permissions.

Some servers give no way to renew a login. It then works until its token ends, which may
be after an hour or a day; `ck auth list` shows the date when the server names one.
After that, sign in again with `--replace`.

If a server no longer knows the client that it registered for your login, for example
because it was set up anew, the login can't be renewed any more and needs a new sign-in.

---

## 4. Categories and routing metadata

### Categories

A category is a bare name matching `^[a-z][a-z0-9-]{1,31}$`. Grants can select on a
category, so a category assignment changes what a grant reaches; assigning one requires the
master key.

The catalog seeds purpose categories such as `llm-provider`, `data-warehouse`,
`cloud-infrastructure`, `web-search`, `browser-session` and `connector`. The set is
not closed: an operator can assign any valid name. The seeds are what a new
credential is stamped with at creation:

- Search-only API-key entries are Tavily, Kagi, Exa, Parallel, Brave, Firecrawl, Jina, TinyFish
  and SearXNG; they are `web-search` and never `llm-provider`. Many SearXNG instances need no key;
  store `apikey:searxng` only if your instance requires an API key. SearXNG is self-hosted, so
  login stores the key unchecked; a wrong key shows up on first use.
  DeepSeek, Ollama Cloud, Perplexity, Synthetic and Z.AI are dual-use API keys, so new records
  receive both `llm-provider` and `web-search`.
  Kimi for Coding (`apikey:kimi-for-coding`) is a separately managed live credential with no
  catalog row; its categories must be assigned explicitly rather than inferred from the catalog.
- Login entries are `llm-provider`, except Snowflake (`data-warehouse`), DigitalOcean
  (`cloud-infrastructure`), Devin (uncategorized), Google Workspace (`connector`), and
  Notion, Linear, Atlassian, Canva, Stripe, Vercel, Figma and Supabase (`connector`).
- New remote MCP static keys (`apikey:mcp-remote:<label>`) join `connector` by default.
  The service name is built in and cannot be registered with `ck auth provider set`.
- A credential that speaks a provider's OAuth protocol is also stamped `<adapter>-native`.
- Every new `cookie:` record is stamped only `browser-session`.

The catalog assignments are per-entry fields in `crates/claustrum-providers/src/catalog`;
no fallback infers a category for arbitrary service names. `ModelVendor` (`serves`)
is a separate, advisory vocabulary that never authorizes.

```sh
ck auth categories                                   # every category, its count, and the grants naming it
ck auth set-category <id> --add llm-provider         # or --set <csv> / --remove <csv>
ck auth reclassify --from-registry                   # refill EMPTY sets from the catalog
ck auth reclassify --from-registry --force           # also replace differing non-empty sets
```

The Alfonso desktop app can change a key's groups, too. On the computer where you change
them, at Careful and Locked a change that lets a program use a key it couldn't use before asks
you to verify it's you. The question names the key and the group, for example
`Add apikey:openai:work to the group "Embedding model keys"`. Taking a group away never asks.

The groups of a synced key change on your other computers, too, and these don't ask again,
whatever their own safety level is. What counts is the level of the computer where you made
the change, or the one you set for all your computers.

`reclassify --force` refuses if it would remove a category an active grant selects on. A
category set an operator deliberately cleared is refilled by a later `reclassify`, so keep it
empty by not rerunning reclassify, or clear it again afterward. With
[`media_keys_for_new_keys: "ask"`](#vault-safety-settings), the ordinary refill leaves
out `media-provider`. `reclassify --force` overrides that rule in bulk: it can restore
`media-provider` without asking about each key. With `terminal_widening: "approve"`, a
forced run that adds reach still needs you to verify it's you. A transition writes one
`set_category` audit row; a no-op is silent.

### Provider ids and subscription tier

Provider ids are catalog mappings, not authorization categories. When you save a new API
key, sign in to a subscription, or import a catalogued credential, the vault saves the
credential and its default provider ids together. A ChatGPT import, for example, defaults
to `openai`. Replacing an import keeps its provider ids and fills in catalog defaults only
if none are stored. On a new deposit, `--provider-id` values take precedence.

Model Runner uses a model key or login only through its provider ids. Updating the vault
does not fill in missing ids on existing records, so `ck auth status` and `ck auth list` name each one
without any: with the command that adds the catalog's id, or with the sentence that Model
Runner has no models for that service. You can set the mappings and override detected plan
tiers explicitly:

```sh
ck auth set-providers --id oauth:anthropic --set anthropic claude-code
ck auth set-plan --id oauth:anthropic --tier max_20x
ck auth set-plan --id oauth:anthropic --clear
ck auth list
```

`set-plan` needs exactly one of `--tier` or `--clear`. A tier is a lowercase ASCII letter
followed by lowercase letters, digits or underscores, 1–32 characters. The pricing service
owns the vocabulary; current tiers include Anthropic `pro`, `max_5x`, `max_20x`,
`enterprise`; OpenAI `free`, `go`, `plus`, `pro_100`, `pro_200`, `pro_500`, `edu`,
`enterprise`; and xAI `free`, `supergrok`, `supergrok_lite`, `supergrok_heavy`,
`supergrok_plus`, `x_premium`, `x_premium_plus`. `--tier` always wins over automatic
detection; `--clear` removes only the override and reveals the detected tier. **An absent tier means
unknown, not a default plan.** Replacements into a different account and `set-identity`
clear both the old override and the old detection.

Automatic detection reads ChatGPT's and xAI's access-token JWT at login and every refresh,
and makes one bearer profile request for Claude at login. For refreshing Claude logins it also
checks after each successful refresh. The post-refresh observation is
held durably across vault restarts and lands only with the next refresh's token commit,
without an extra record-version bump. A failed observation write only loses that reading;
replacing or removing the credential discards it. Active long-lived Claude logins instead
get a profile check five minutes after the daemon starts and then daily. A changed plan is
saved with a new record version, without changing the token. Unknown plan strings give no
tier rather than a guess. The exact mapping, timing and staleness
bounds are in [the wire contract](wire-contract-v1.md#operator-asserted-plan_tier-migration-16).
Overrides do not update automatically: reassert or clear one after an out-of-band plan change.

**Table layout:** when any row has a tier, `ck auth list` and the inventory in `status` add a
sixth header word, `PLAN_TIER`, after `PROVIDERS`, and every row has a sixth field (the tier
or `-`). Detected tiers carry a `*` suffix, e.g. `max_20x*`, explained in a footnote. An
optional `by=<principal>` follows as a trailing annotation with no header word. With no
tiers, the five-word `STATE VER CREDENTIAL CATEGORIES PROVIDERS` header is unchanged.
Scripts should use `ck auth list --json` rather than parse the human table. It emits one
versioned JSON inventory, sorted by id, with metadata but no payloads, handles or emails.

### Charge basis for API keys and gateways

Use `ck auth set-charge-basis --id <id> --basis metered_api` for pay-per-use
billing, or `--basis subscription_included` when usage is covered by a plan.
Use `--clear` instead of `--basis` to return to Model Catalog's rules. Only a
saved API key or gateway can have an override. The vault drops the override if
the credential is removed and created again. After an online `ck auth put`
creates a company gateway key, if Model Catalog proves no model uses that
vendor's gateway keys yet, the CLI adds a `Note:` on stderr explaining that the
key has no effect until the model list supports it; offline puts, a covered
vendor, an uncertain or unanswered Model Catalog, and key rotations never add
that note.

Marking a credential `subscription_included` lets apps skip spend checks. At
Careful and Locked, the daemon waits for the computer's confirmation before
making that change, including when requested from the trusted desktop.
Setting `metered_api` without an allowance or using `--clear` does not require
that confirmation. In
`ck auth list --json`, absent charge-basis fields mean the vault does not know how the
credential is billed, not that usage is included.

#### Monthly free allowance

For a pay-per-use key, use both `--allowance` and `--unit`, for example:

```text
ck auth set-charge-basis --id apikey:tavily:work --basis metered_api --allowance 1000 --unit request
ck auth set-charge-basis --id apikey:parallel:work --basis metered_api --allowance 5.00 --unit usd
```

Use the provider's catalog unit; only `usd` accepts fractional amounts (up to
two digits). At Careful or Locked, adding an allowance, raising it or changing
its unit requires confirmation. Lowering it in the same unit does not. Setting
a basis without the allowance flags removes the allowance; `--clear` removes
both the allowance and the override. `ck auth list --json` shows it as
`charge_allowance`. The vault only saves the setting on this computer; the
Spending Tracker counts usage and applies the monthly credit.

---

## 5. Give a consumer access

There are three ways a consumer reaches a credential. Pick by what the consumer is.

| consumer | mechanism | operator command |
|---|---|---|
| anything that can keep a `0600` file | capability handle | `ck auth mint-handle` |
| a module the supervisor spawns | grant to `reserved:<module>` | `ck auth grant` |
| a host-launched process with no supervisor identity | enrollment, then grant to `enrolled:<name>` | `ck auth enroll approve`, `ck auth grant` |

### Vault safety settings

| Setting | Default | Stricter value |
|---|---|---|
| `media_keys_for_new_keys` | `"automatic"`: keep the provider's default groups. | `"ask"`: a new key joins the default `media-provider` group only with an explicit Yes. |
| `terminal_widening` | `"allowed"`: `ck auth` applies changes without the widening check. | `"approve"`: a live `ck auth` change that widens access needs you to verify it's you. |

Explicit grants and revokes from `ck auth` also appear in Approvals history when
Approvals supports the reports. This includes grants added by approving a plugin,
grants removed by revoking it, and secret grant revokes. A remote permission's
history line records that you asked here to remove it; it does not mean the other
computer has received the removal. Deleting a saved key, changing GitHub settings,
and answering an Approvals card do not add a separate permission-history line.
If the vault or Approvals is offline, the audit log still records the command; up to
200 recent commands wait to be reported for up to 30 days.

On the phone, a key's plan, "paid by a plan" and a monthly allowance never ask for that check, at any level. In the terminal and the desktop app of this computer the last two ask at `"approve"`. From the desktop app on another computer every change to this vault's sign-ins, keys and secrets asks, at any level, and the question appears on that other computer.

The Safety level picker sets `media_keys_for_new_keys` to "New provider keys can pay for voice and media" at Open, Balanced and Careful and to "Each new provider key asks before it pays for voice and media" at Locked, and sets `terminal_widening` to "Access changes from ck auth apply at once" at Open and Balanced, to "Access changes from ck auth wait until you verify it's you" at Careful, and to "Access changes from ck auth are refused; only the Alfonso app can make them" at Locked. The vault records the same value, `"approve"`, for Careful and Locked. At Locked the service answers the vault's question with `app_only`, and `ck auth` exits 8 with that reason and says what to do.

Both settings are fleet-wide. Until someone publishes a fleet value for a setting,
each computer keeps its own value. After that the stricter of the fleet value and the value
in the computer's own `claustrum.jsonc` counts. A relaxed local value can't loosen the one
for all your computers, because what it lets in would reach the others; a stricter local one
still counts. The settings service itself lets a local value win, so it can show a relaxed
one as the value of this computer. `ck auth status` shows what the vault uses. To relax the
setting on one computer, relax it for all. A local lowering still needs approval.

Change these settings through setup or the Safety level picker, or use the
[daemon's config approval workflow](#keep-this-computers-vault-separate) for local
changes. The vault records the values the daemon delivers; it never reads these two
settings directly from `claustrum.jsonc`. While approval of settings changes is on, a
hand edit doesn't change them until you approve it. While it is off, the daemon takes
the file as it is at its next start, so any program that runs as you can relax both
settings on this computer. A refused, invalid or missing delivery
does not lower a recorded setting. On an older daemon without the gate, setup and the
picker cannot change either setting; the last recorded values (or the defaults on a
fresh install) remain in force. If the vault is stopped, offline `ck auth` keeps using
its recorded values until the vault starts and receives the new ones.

`ck auth status` reports the same `safety:` line live or offline, for example:

```text
safety: voice and media keys ask; terminal access changes approve
```

An unreadable or unrecognized value is shown as the stricter value. An unreadable
setting cannot authorize a guarded write. These settings govern operations through
the vault and `ck auth`; they do not protect against a process with direct access to
both the master key and the store file, or prevent someone who can write the store
file from lowering the recorded values.

#### Let voice and media use a new key

At `"ask"`, `ck auth put` and `ck auth login` ask before reading a qualifying key,
and `ck auth import` asks once per qualifying new id. The default answer is No.
Naming groups with `--category` or picking the provider's media default in the same
run needs no separate question. Without a terminal, including piped input, a new key
that relies on media defaults is stored without `media-provider` and the CLI tells
you how to add it later: `ck auth set-category <id> --add media-provider`.
The recorded setting at commit decides; an intervening change can override what
the CLI saw before prompting. Existing keys, replacements, shared copies and
gateways keep their groups. In the desktop app the choice applies to new key
entries advertised with media defaults, not to browser or device logins.

#### Approve changes that widen access

At `"approve"`, `ck auth` prints `waiting for you to verify it's you: <summary>`
when its preview says the vault will ask. The preview is advisory; the vault
checks again at commit and refuses effects that the operator did not confirm.
The confirmation is Verify it's you (Touch ID, Windows Hello or a password).
If the prompt appears on another device, check the asking computer's name.

On a Linux computer without a screen, such as a server you reach over SSH, the
question appears in the terminal where you ran `ck auth`, and you answer with your
account's password. This needs the `polkit` package, a terminal (not a script or a
pipe) and an account that has a password; set one with `passwd` if you sign in with
an SSH key only.

| When an admin operation widens | Operations |
|---|---|
| Never | Reads, status and previews; invalidating, logging out, removing credentials or remote copies, revoking handles or grants, denying or revoking enrollments, denying SSH use, deleting secrets and rejecting a transfer. Also enrollment labels, setting identity or plan, clearing conditions, operator signing except account-device approval, setting the federation self id, resuming/receiving a transfer, preparing a GitHub App manifest, asking ahead for a new App, opening/retrying a relay slot and rotating the App webhook. Old prefix-grant create/revoke requests are refused before approval. |
| At every safety level | Letting a new device into your CortexKit account with `ck account devices approve`. |
| Always | Creating a grant, approving or reissuing enrollment, minting a handle, creating a GitHub App (asked before GitHub opens), sending a key to another computer (`ck auth transfer send`), accepting a transfer, recovering the transfer key, adding a remote credential, granting member access, moving module secrets and putting back a Connected Devices identity. |
| When a switch changes | Turning on multi-host secrets, Basic sign-in, local-program secrets or desktop confirmation. Changing the phone gate or federation gate widens in **either** direction. Turning on the federation gate can activate stored member grants; the summary lists them as `may activate`. |
| When the operation meets a condition | Reactivating a record that is not active; initializing a transfer key when none exists; adding an SSH target; putting a secret under a new name; setting secret home to a target other than this vault or unset. An invalid secret put or one using an existing name is refused without a confirmation. |
| When a provider descriptor changes for a service with a saved key, also one that is switched off or damaged | Editing `auth_header`, `auth_scheme` or `fusiform_provider_id` (including clearing one), adding or replacing hosts, clearing all hosts, or removing a registration that has a descriptor. Removing hosts while leaving a nonempty subset, editing only category or route defaults, and removing a registration without a descriptor do not widen. |
| When new reach is added | Storing or replacing a credential (including explicit category, media choice and identity-policy variants), creating a gateway, setting categories or provider ids, and reclassifying. A replacement that revives a retired or corrupt record also widens, even without a grant. |

Account-device approval is separate from vault access changes. Compare the
twelve digits in the question with the code on the new device; decline if they
do not match. This works at Locked without changing the safety level, and on a
headless Linux computer it uses the terminal where you ran the command. The vault
must be running, and the local CortexKit service must support this check. The
account service, not this computer's clock, decides whether the challenge has
expired. If the account service says the challenge expired, run the command again.

Reach means a principal gains a permitted operation on an active or needs-reauth
credential. This includes access from stored grants, from modules connected now
through their declared grants and the keys picked in their approved settings, from
other computers' member grants, and from live access handles. A category assignment can add reach
to an existing reader, and creating an id can give effect to an exact grant already
naming it. The declarations and picked keys last seen from modules not connected now
can also identify gains, but
cannot cancel a gain from another source. If the vault cannot prove the change is
narrower, it treats it as widening. Replacing an active key with unchanged groups
and no new access does not ask for widening approval.

When you replace a key, the automations that use it keep working with the new key,
even when you replace it offline. You don't have to approve the automations again.
If the replacement itself requires approval, the question still names how many
automations use the key.

**Before a service's first key:** saving a registered provider's hosts and auth
settings does not ask if no key is saved for that service, not even a switched-off one.
The first key may not ask either: its create asks only if it adds reach, and a
desktop create is exempt. Any check for the first key approves the key's reach,
not the hosts saved earlier.

**Admission and exemptions:** the widening check applies to the authenticated
`ck auth` route. Desktop logins and key sessions, desktop `apikey.create`,
`gateway.create` and `key.create`, app operator-bind calls, and other internal vault
callers are exempt; the media rule still applies. Any check these desktop actions
already require is unchanged. For `GitHubAppCreateComplete`, the vault makes the
approval decision once, before the irreversible code exchange. Once admitted, it
records the App credential even if a raise to `"approve"` or route closure happens
during the exchange: the vault holds the only copy of the key.

**With the vault stopped:** a widening change at `"approve"` exits 9 and prints:

```text
refused: approval_requires_vault: this change gives something new access and needs you to verify it's you; start the vault module and run the command again
```

Narrowing changes still work offline if the command otherwise supports offline
operation. The existing refusal for commands that require the daemon comes first.
At the safety level Locked the service refuses the check from `ck auth` with the reason
`app_only`. The text then says that only the Alfonso app can make this change.
Live declines exit 7 (`approval_declined`); an unavailable check (`approval_unavailable`)
or a stale approval (`approval_stale`) exits 8. The requested change is not written.

### Capability handles

Handles and enrollment tokens are vault-local bearer secrets: never pass them to a peer
vault. With federation mapping on, a federation channel rejects either parameter before
resolving it. Turning mapping off restores release-1 bearer-scoped reads, even when the
forwarded `fed-` principal itself is refused; those reads do not apply the access-token
projection. Gate-off rollback therefore does not make leaked local handles or tokens safe.
Remote records have no handles; local consumers use their own vault's scoped grants.

```sh
ck auth mint-handle --id oauth:anthropic
```

The command prints the raw handle (`ckh_...`) to **stdout exactly once**, never to stderr;
the stderr revocation hint uses a non-secret placeholder. Only its hash is stored.
Write it into the consumer's config as a `0600` file. Mint a **separate handle per
consumer**: handles are the revocation unit, so cutting off one consumer is one
`revoke-handle` and nobody else notices. Handles survive `login --replace`.

```sh
ck auth revoke-handle --handle <ckh_...>      # or --hash <stored handle_hash> when the raw value is gone
ck auth revoke-all-handles --id <id>          # the record stays refreshable
```

To verify, the consumer's next `credential.get` succeeds; after a revoke it answers
`not_found` (indistinguishable from an unknown handle, by design).

`revoke-handle` exits 6 if no live handle matched. A script that deliberately revokes the
same handle twice can accept that code; otherwise check the target before proceeding.
`--hash` takes the stored `handle_hash`, not a SHA-256 digest of the raw token.

### Grants

```sh
ck auth grant --principal reserved:<module> --selector-kind exact --selector <credential-id> --operation read
ck auth grant --principal enrolled:<name>   --selector-kind category --selector <category> --operation read
ck auth grants          # hand-made grants, read-only
ck auth grants --declared # last-seen declared and settings grants, read-only
ck auth revoke-grant --principal reserved:<module> --selector-kind exact --selector <credential-id> --operation read
```

`exact` matches one credential id byte for byte; `category` matches every credential carrying
that category, and moves as categories are assigned. Each operation is a separate authority
and none implies another:

| operation | authorizes |
|---|---|
| `read` | `credential.get_scoped` (the token itself), and scoped `status`, `public_key` and `report_auth_failure` |
| `sign` | `credential.sign` with a signing key |
| `open` | `credential.open` with a KEM key |
| `seal` | Encrypt a message as a vault-held key's authenticated sender ([HPKE encryption](wire-contract-v1.md#13-credentialseal)); exact selectors only |
| `list` | the row in `credential.list_scoped`, with its identity (`account_id`, `email`, `org_name`) and `refresh_adapter`, and nothing else |
| `deposit` | `credential.deposit_cookie` for `cookie:` records only; requires a reserved principal and the `browser-session` category; grants no read access |

`list` is the account roster without the tokens: grant it to a module that chooses between
accounts but must never fetch one. A `list`-only principal is refused by every other scoped
operation with the same `not_found` as a principal with no grant.

`grants` rows contain the principal kind and id, selector kind, selector, operation and
creation time, sorted by principal, selector, then operation. An empty table prints
`no grants`. Revocation is exact over all four fields: revoking `list` leaves a `read` grant
on the same selector in place.

To verify a grant took effect, the module's next scoped call succeeds, and `ck auth events`
normally shows one `scoped_first_use` row for the (credential, principal, operation) tuple.
The vault ignores a failure to write that row, so the call itself is the proof, and a missing
row is none.

### Declared grants

A first-party module can receive the grants in its daemon-approved
`provider_declarations.claustrum` entry when it binds to the vault. These grants supplement
hand-made grants; they are not rows created by `ck auth grant`. Only an attested
first-party module calling for itself on its own reserved route qualifies. Enrolled
programs, relay calls and federation callers do not inherit declared authority.

Agents and Projects can declare its GitHub clone-token grant in entorhinal's approved
`provider_declarations.claustrum` entry:

```json
{"v":1,"grants":[{"exact":"opaque:cortexkit-github","operation":"installation_token"}]}
```

Only `reserved:entorhinal` may declare this operation, and only with that exact selector.
Other principals, category selectors and exact ids are skipped without failing the bind.
The declaration does not create a hand-grant row. The equivalent hand grant remains
available when an operator prefers it:

```sh
ck auth grant --principal reserved:entorhinal --selector-kind exact \
  --selector opaque:cortexkit-github --operation installation_token
```

```sh
ck auth grants            # unchanged hand-grant stdout
ck auth grants --declared # only the last-seen declared inventory
```

Plain `ck auth grants` keeps stdout byte-identical, even when declared grants exist,
so strict parsers keep working. When declared rows exist, it adds a one-line stderr
pointer to `ck auth grants --declared`, not another stdout section. The opt-in command
prints `declared grants (last declaration each module presented):` and columns
`MODULE  SELECTOR KIND  SELECTOR  OP  REACHES  FIRST SEEN`. `REACHES` counts matching
credentials for a category and is `token` for an audience and for the exact
`installation_token` declaration. `FIRST SEEN` is the time the
module's stored declaration digest or grant set last changed, not its last connection.

The inventory is **not live authority**. It shows the last declaration each module
presented, and a route bound earlier may hold an older set than the one listed. A stored
row for an uninstalled module authorizes nothing. Each route uses its captured set until
that bind ends; re-bind replaces it and Goodbye drops it. A declaration can change within
one module process: each change bumps the attestation's `authority_epoch`, and the daemon
closes the module's routes with reason `authority_changed`. Declared authority never
outlives its bind.

To remove declared authority, change the module's **approved declaration in the daemon's
configuration**. Approval changes take effect at the module's **next re-bind**; restart
the module to obtain a new bind. The last-seen stored row is replaced at that bind.
`ck auth revoke-grant` cannot override a declaration: a tuple listed only there refuses
with `declared_grant` / `permanent` and names this remedy. If a matching hand-made row
also exists, revoke removes it normally and reports that the last-seen declaration still
lists the tuple. Creating a hand grant already covered by the declaration also succeeds
normally and reports the overlap. Do not mistake either message for a live-route check.

Both online and offline inventory reads omit malformed declared rows and print one stderr
line if declared grants could not be read completely. With zero well-formed declared rows,
`--declared` prints no table; an incomplete read still prints its stderr warning, while
plain grants stdout remains unchanged. An offline store at schema step 44 has no declared
section or warning. New CLIs against old daemons show no declared table. `ck auth list`
(including `--json`) and `ck auth status` output are unchanged.

The `declaration_seen` audit row records a change of declaration digest or canonical
grant set, including clearing a previous declaration. Its actor is `reserved:<module>`;
its target is `declaration|<digest>` or `declaration|none`. To check its `payload_hash`,
compute plain SHA-256 of the exact stored `grants_json` bytes and compare lowercase hex.
An unchanged bind does not add another row, even if only the approved-declarations digest
or origin changed. A store failure gives the new route no declared grants; inspect the
WARN and retry the bind after repairing the store.

### Keys picked in module settings

On stamped installs, approving a key in a module's settings gives that module exact
read access to the key. The key must be an API key, including a gateway key. Other
credential kinds remain unavailable. On an unstamped install, a settings pick still
needs a hand grant.

`ck auth grants --declared` shows last-seen picks in a separate table with source
`settings`. Plain `ck auth grants` continues to show hand grants only. The settings
table is not a live-route check, and the connectors page does not list this source.
`ck auth revoke-grant` refuses a settings-only tuple and tells you to remove the key
from the module's approved setting. The next bind applies the new setting. If a
matching hand grant also exists, you can revoke it normally without changing the pick.

`settings_refs_seen` is written when the approved revision or the list differs from
the last one this module bound with. It records the hash of the sorted list, not its
contents. Repeating the same snapshot produces no new audit row.

### Enrollments

A host-launched consumer (for example an editor plugin) has no supervisor launch nonce. It
proposes a name over the read plane and waits; only the master key can admit it.

```sh
ck auth enroll list                                       # pending requests and live enrollments
ck auth enroll approve --request-id <id> [--name <name>]  # admit a NAME; mints no token
ck auth enroll deny --request-id <id>
ck auth enroll revoke --name <name>
ck auth enroll reissue --name <name> > token-file          # prints the new token alone
```

Approval admits a name and mints nothing: the consumer's own poll mints the token,
authenticated by a request secret only it holds, so neither an operator nor a squatter can
collect a token for a name they do not hold. `--name` overrides the proposed spelling, which
is a stranger's claim rather than a fact. After approval, grant `enrolled:<name>` what it
needs. In `enroll list`, `awaiting-poll` means admitted but never collected: a stalled
handover, not a live consumer. When a poll or the vault's expiry sweep finds an expired
approval for which no token was issued, the entry disappears from `enroll list` and
the name can be approved again. Grants on the name stay in place and still require
explicit consent before the next consumer can inherit them.

If the connection breaks while the vault sends the token, the plugin can poll again
for 10 minutes after it first collected. It gets a new token, and the one from the lost
reply stops working. `ck auth events` shows this as an `auth.enroll_poll` entry with the
detail `collected_again` (repeats in a row share one entry with a count); the first
collection has the detail `approved`. After the 10 minutes, or once the token was rotated
or reissued, the plugin hears `already_consumed`. If it has no working token then, run
`ck auth enroll reissue` and give the plugin the new one.

A plugin can request up to four `read`/`list` grants with its proposal. `enroll list`
and `enroll approve` show the stored list and how many credentials each grant reaches
now (including exact ids and the reclassification hint for uncategorized accounts).
Review that reach: approving a host hands it access to your accounts, and stays a
manual operator decision. To approve and grant in one transaction, use:

```sh
ck auth enroll approve --request-id <id> --grant-requested
```

The grants follow the approved name, including a `--name` override; there is no
second name to copy into a grant command. With no explicit choice, a terminal asks
`Approve and grant these? [y/N]`. Without a terminal, choose `--grant-requested` or
`--no-grants` (approve the enrollment only); the flags are mutually exclusive.
Requests without proposed grants keep the two-step procedure above. Retrying a
proposal never changes the stored list the operator sees or approves.

A plugin may also propose a display name, such as `Claude sign-in for Pi`.
`enroll list` shows it beside the request; approval keeps and prints it. To replace
the label, use `ck auth enroll approve --request-id <id> --display-name <text>`.
Labels are trimmed and must contain 1–40 Unicode scalar values, without controls,
line or paragraph separators, bidi controls or zero-width characters (the exact
code points are in the wire contract). An empty label refuses rather than clearing
or truncating the proposal. Without a proposal or override, no label is stored.
Rotation and reissue keep the approved label; revocation removes it. A later
enrollment under the same raw name starts with its own approval's label, if any.

To name an already-approved enrollment, including one approved before labels were
available, run `ck auth enroll label --name <name> --display-name <text>`.
To remove its label, use `ck auth enroll label --name <name> --clear` instead.
Exactly one of `--display-name` and `--clear` is required. The same label rules
apply; an empty string is not a way to clear. The enrollment must be live.
The command preserves grants, tokens and approval details. Repeating the current
label succeeds with "nothing changed" and adds no audit row. `enroll list` shows
the updated label. Phone and desktop apps receive it as `holder.label` on
`permissions.list` grant rows for that enrolled consumer.

`revoke` stops the token from resolving immediately; a revoked enrollment answers like an
unknown token. In the same transaction it revokes every grant on `enrolled:<name>` and
appends one `grant_revoke` audit row per revoked grant, preserving the history without
letting a later consumer inherit the reach. The CLI prints each revoked grant.

An unused name may still have grants from an older revocation or from preprovisioning.
`enroll approve` lists those grants and refuses unless you either revoke them with
`ck auth revoke-grant` or pass `--keep-grants` to explicitly give them to the new consumer:

```sh
ck auth enroll approve --request-id <id> [--name <name>] --keep-grants
```

If the vault asks you to verify it's you, the question names the grants that the plugin gets
with either option, for example `Approve enrollment <id> notes-helper. It can then read the
group "Model provider logins and keys"`. If there are too many for the prompt, it names the
first ones and says how many more there are. A grant that is added after the question stops
the approval; run the command again.

Token rotation (`auth.enroll_rotate`) keeps the same consumer and preserves its grants.
`reissue` also keeps grants and writes a new token; the previous one stops working the
moment the new one is minted. The consumer-side ceremony is in
[the wire contract](wire-contract-v1.md#21-enrollment-for-a-consumer-with-no-supervised-identity).

### Approving from the Alfonso desktop

The Alfonso desktop can also approve a plugin's enrollment, or give a module or an
enrolled plugin more access, without the master key. The desktop asks the vault
(`operator.request`); the vault checks everything the change would check, stores a
pending request and files one approval card in Cingulate. The person approves it
in an Alfonso app, which signs the card's statement after you verify it's you
(Face ID, Touch ID, Windows Hello or the password), and the vault applies the
change in one transaction. The
card shows the computer, the plugin's names and display name, and every grant the
change writes. The wire details are in
[the wire contract](wire-contract-v1.md#20a-desktop-access-approvals-operatorrequest-operatorrequest_status-accessapprove).

If Approvals goes back to an earlier copy of its store, the vault sends its open approval cards again when Approvals starts. You need to do nothing.

Limits to know:

- **Only `read` and `list` grants**, with an `exact` or `category` selector, can be
  requested from the desktop, and an enrollment can carry at most the four grants
  the plugin proposed. Every other operation (`sign`, `open`, `deposit`,
  `account_token`, `seal`, `policy_token`, `installation_token`) and `--keep-grants`
  stay at the terminal:
  `ck auth grant` and `ck auth enroll approve`.
- **Only enrolled names.** The desktop grants access to `enrolled:<name>` only when a
  live plugin has that name; otherwise it is refused `principal_not_enrolled`. A
  plugin that is still asking to enroll gets its access with its enrollment card,
  from the grants it proposed. Approval is for the plugin that was reviewed: if it is
  revoked and the name enrolled again before approval, the request fails.
- **Only the secrets home approves**, until the vault has moved to permissions for all your
  computers. Before that, a vault whose Fonso secrets live on another computer refuses desktop requests and approvals with `secret_home_elsewhere`,
  naming the home (`remote_setup_incomplete` while that setup is unfinished),
  because the phone's approval key is registered only on the home. Approve a plugin
  that enrolls on such a computer with `ck auth enroll approve` there.
- **An approver must exist**: a paired phone approval key, or the
  [desktop confirmation](#desktop-confirmation) switch. Without one, the desktop gets `no_approver` and nothing
  is stored.
- A request stays open **one hour**. A decline in the app refuses it; an unanswered
  one expires, and the desktop can ask again: the plugin's own request waits one more hour
  after each card. Twelve hours after the plugin asked, it has to ask anew. At most 16 requests are pending at a time. Approving an enrollment
  gives the plugin at least 15 minutes to collect its token.

Every request writes an `access_request` audit row with the actor
`operator_app:alfonso-desktop`. Every approval writes an `access_approval` row whose
actor is the approver: `fed-phone:<fingerprint>` for a paired phone, or
`desktop_confirmed:fed-computer:<32 hex>` for a confirmation on this computer. The enrollment or grant audit row
and the new enrollment's `approved_by` carry the same actor.
`ck auth enroll list`, `ck auth grants` and `ck auth audit` show the result as for a
terminal approval.

### Connect OpenCode or Pi

The [claustrum-auth](https://github.com/cortexkit/claustrum-auth) plugin serves OpenCode 1,
OpenCode 2 and Pi from the vault through an enrollment. It never reads handle files.

1. Quit OpenCode and Pi, then run `npx @cortexkit/opencode-claustrum-auth setup`. It
   registers the plugin in each host it finds and proposes one enrollment per host:
   `claustrum-auth-opencode` and `claustrum-auth-pi`.
2. While setup waits, approve each request with the id it prints. Then grant the name read
   access to the `llm-provider` category, at any time before you turn a provider on:

   ```sh
   ck auth enroll approve --request-id <id> --name claustrum-auth-opencode
   ck auth grant --principal enrolled:claustrum-auth-opencode \
     --selector-kind category --selector llm-provider --operation read
   ```

   Repeat both with `claustrum-auth-pi` for Pi. If setup stops waiting first, approve the
   request and run setup again.
3. Turn each provider on in its host: `/claustrum use <provider>` in OpenCode 1 and Pi, or
   `opencode auth login <provider> --method claustrum-auth` in OpenCode 2. Setup prints the
   exact commands for the providers it found.

The plugin skips OpenAI, Anthropic and Antigravity credentials, which their own plugins
serve. The plugin's
[setup guide](https://github.com/cortexkit/claustrum-auth/blob/main/docs/setup.md) has the
full steps.

---

## 6. Start the daemon; consumers read over the route channel

The supervisor runs the daemon. Once it is up, a consumer reads a credential:

```
catalog.list
  → route.open(ManagementSurface, module_id = "claustrum")
  → credential.get { handle: "ckh_..." }   // returns the opaque payload
```

The daemon resolves the handle, refreshes the token if stale, and returns the payload. An
unknown or revoked handle is a uniform `not_found`.

On Linux, both `ck-claustrum` and `ck-auth` make themselves non-dumpable before processing
arguments or loading credentials, and refuse to start if that fails. This also makes
`/proc/<pid>/exe`, `fd/`, `environ` and `maps` unreadable to same-user processes, so
`ck module status claustrum` reports the running image as `not readable (non-dumpable)`; that is
expected, not a failed deployment. On Windows both binaries replace their process DACL at
the same point. On macOS the hardened-runtime signature does this job.

A consumer that observes a 401/403 should call `credential.report_auth_failure { handle,
provider_status, record_version }` with the version it was served. If the vault has since
refreshed to a newer version, the report is a silent no-op.

### Delayed grant revocations

Before placing a build that advertises `grant-revoke/v1`, obtain explicit
approval and record evidence of all of the following. A successful bind or an
empty durable is not evidence that these prerequisites are met.

- **Local bus provisioning, where Message Bus is installed.** On the vault's authenticated box account, provide
  `m_claustrum_revokes` filtered to `event.cingulate.grant_revoke.v1.claustrum`,
  with only Cingulate authorized to publish requests. Cingulate's confirmation
  durable must filter `event.claustrum.grant_revoke_applied.v1.cingulate`. Verify
  explicit per-message acknowledgement (not cumulative), unlimited maximum
  deliveries, maximum ack-pending greater than one, and retention of unread
  and unacknowledged requests throughout the supported outage window. Preserve
  cursor continuity: never recreate the durable starting beyond an unapplied
  request. The vault does not create, change or validate these settings. A full
  ack-pending window holds back new deliveries until a slot frees; it does not
  stop work or redelivery for messages already admitted.
- **One continuous store per durable.** Exactly one store consumes that durable throughout
  its lifetime, not just one vault process at a time. A second vault or a
  different store path, even a sequential swap on the same box, cannot inherit
  safety from the old store's acknowledgements. A box account match does not
  prove intact broker storage. An older snapshot, lost retention, reset cursor,
  or loss of the one-store continuity makes a drain untrustworthy. Reissue the
  affected revocations through Approvals; do not copy suppression state between
  independent stores. Ordinary supported vault recovery keeps committed
  confirmations and suppression in that store; it is not permission to restore
  a snapshot from before an acknowledged revoke.
- **Callosum and machine identity.** Before first drain, a reviewed request can
  require outbound reachability to Callosum and a valid machine ID. A local
  `fleet:` request with candidate pairs also needs the machine ID. Arrange for
  the ID and the daemon's outbound client to be available at startup. A client
  present at startup retries through outages; a daemon started without one
  does not acquire it in process. Restart that daemon with its outbound client
  after restoring connectivity. If the machine ID was missing, restore the
  supervisor's machine identity before starting the daemon again. An unapplied
  request remains outstanding even when later independent requests can finish.
- **Unattended readers.** Verify that Automations and other unattended consumers
  handle the transient reply defined in the [wire contract](wire-contract-v1.md#durable-grant-revocation-grant-revokev1).
  The vault does not retry the caller's operation for it.
- **Revocations on all computers.** A build that also advertises
  `grant-revoke-fleet/v1` needs an Approvals and apps that handle the terminal
  fleet errors, including `recovery_reset`.

On each start, the vault holds back gated grants until its local durable has no
unread or unacknowledged requests, unless the supervisor proves Message Bus is
not installed as described below. This does not block the daemon from
registering, admin and Approvals management calls, or independently authorized
access. For covered calls there is at most a two-second wait from arrival. An
interactive caller then gets a fresh card; an unattended caller gets
`grant_revocations_pending` with class `transient`. No credential, token or
signature is released through the gated grant. `credential.list_scoped` and
`auth.watch_scoped` answer the same when the caller has a gated `read` or `list`
grant, and so do `bot_grants.active` and `bot_grants.watch`: a consumer would take
what is missing from a shorter list for removed. An open watch stays quiet. After
first drain a later outage on that same account does not suspend access; a
different authenticated account closes the barrier and needs its own fresh
drain, even on a return to a previously used account. This barrier does not
clear the separate pause on fleet grants while their signed records catch up
after recovery or adoption.

#### A computer without Message Bus

The vault can serve its saved grants without a drain when one successful
supervisor `catalog.list` reply reports `catalog_complete: true`, contains no
`ckbus` entry, and either contains no Approvals (`cingulate`) entry or lists
Approvals with the capability `grant-revoke-without-bus/v1`. A missing
capability on a stopped Approvals is not enough. A stopped, disabled, failed
or restarting Message Bus is still installed. A partial reply during startup
or reload, a failed catalog read, a failed bus connection, and a missing
connection file do not prove absence. An older supervisor that does not return
the boolean `catalog_complete: true` leaves the startup barrier closed unless
the durable drains. Restore the bus and let it drain, or upgrade to a
supervisor that can report a complete catalog and to compatible Approvals if
installed.

The vault keeps checking in the background. If Message Bus is later installed,
the vault starts its reader without closing the gate for the first box account.
A revocation already pending when someone uninstalls Message Bus stays visible as
pending in Approvals and does not hold a barrier opened under this rule.

Gated grants are lasting saved allows from a person's card, including timed
and saved `session` allows, and lasting allows of unproved legacy provenance.
This includes effective fleet pairs even when temporarily hidden in the
management list. The legacy rule by storage family is:

| Legacy family | What the upgrade can prove |
|---|---|
| Credential operation grants (`read_grants`, including enrollment grants) | Upgrade recognizes operator origin when the newest audit record for the tuple is a `grant_create` by `route-admin` or `offline-cli` within a minute of the stored creation time. A principal name or audit target key alone cannot prove it. Installing defaults does not reclassify an existing tuple left unchanged. |
| Agent secret, local sudo and local SSH grants (`secret_grants`) | Legacy lasting allows stay gated. Stored `once` duration remains exempt even when the row is listed. |
| Flow secret grants (`secret_flow_grants`) and flow-entry grants (`flow_entry_grants`) | Legacy saved allows stay gated; a card reference is not an operator exemption. |
| Accepted fleet bot and secret pairs (`fleet_accepted_grants`) | Without recorded operator provenance, legacy lasting allows stay gated; a name or the listed primary is not proof. |

To restore gated access after upgrade, provision or restore the durable and let
it drain. For an eligible tuple that should have operator access instead,
revoke it and re-grant it with the operator command. Creating a tuple that
already exists is not a re-grant. Declared grants, in-call/once approvals and
the [structurally excluded grants](grant-revoke-inventory.md) (including exact
`signing:`/`kem:` and `module-runtime` grants) do not wait. Recorded operator and
built-in/default grants and stored `once` grants also do not wait: as an accepted
residual, a listed grant in one of these categories can serve before a delayed
revocation requested through Approvals while the vault was down takes effect.

#### Invalid deliveries and confirmation lifetime

The vault counts invalid attempts by category (`malformed`, `wrong_authority`,
`mismatched_pair`, `reused_id`, `store_integrity`, `fleet_unsupported`) and logs
at most one diagnostic per delivery attempt. **Escalate** to the publisher with
the category and the parsed revoke ID, if logged; otherwise use the delivery's
stream sequence from operator bus tooling. Do not send the payload, grant ID or
row key. **Resolve** with publisher-side remediation of the original message.
Publishing a corrected event does not clear the original. The vault never
acknowledges, terminates or skips an invalid message. Do not reset the cursor to
clear it. An outstanding invalid request prevents first drain. It does not
close a barrier that previously opened on this account, but restarting in this
state stops gated access again until remediation and drain.

A publish receipt confirms one specific publication, not that any other
computer revoked a grant. The vault waits for it before acknowledging, even for
terminal fleet errors. It keeps application bindings and committed confirmation
bytes for the store's lifetime, and can republish the same confirmation on
redelivery on the original box account. Broker duplicate detection is not a
permanent receipt store. Cingulate retains confirmed revokes for 30 days under
its contract; that is not a vault retention limit. A `fleet_revoke` reference
only confirms local outbox admission, and a `recovery_reset` failure says no
confirmed reference survived, not that the old submission never reached the
signer.

---

## 7. See what the vault holds, and what needs action

```sh
ck auth status       # health ladder + inventory
ck auth list         # one row per credential: <state> v<version> <credential_id> …
ck auth grants       # one row per hand-made principal-scoped grant
ck auth grants --declared # last declaration each module presented
ck auth categories   # categories, counts, and the grants naming them
ck auth usable       # which credentials can still serve or refresh
```

None of these prints a secret. They read the running daemon when one is up and fall back to
the store directly when it is not.

For scripts, `ck auth status --json` prints one object on stdout: `status`, `serving`,
`total`, `safety` (with `media_keys_for_new_keys` and `terminal_widening`),
`recovery_key_id` (32 lowercase hex characters, or `null`),
`earlier_recovery_key_counts` (`true` while an earlier recovery key counts again because an
older store was put back, otherwise left out),
`recovery_change_pending` (a boolean), `recovery_wrap` (`ok`, `missing`,
or `unreadable` when a recovery key is kept, otherwise `null`),
`fleet_recovery_key_id`, `fleet_recovery_key_conflict`, and `fleet_recovery_key_known`,
in that order.
Logins that live on other computers follow in `remote_credentials`, as in
[`admin.status`](wire-contract-v1.md#optional-adminop-grant-inventory-fields), and logins
that went with a removed computer in `lost_logins` (`ck auth remove --id <id>` drops one). Logins of other computers that aren't used
here because their name is taken are in `hidden_logins`, as in
[`connectors.list`](wire-contract-v1.md#logins-that-have-no-row). Each is left out when there
is none.
When saved keys and secrets sync is off, the JSON also includes `"secrets_sync": false`
after `safety`. Health detail says `saved keys and secrets sync is off` without
degrading health for that choice alone. Both report the applied setting, not a file edit.
Turning off login sharing stops this sync, too. Health detail then says `saved keys and
secrets don't sync, because login sharing is off`, and the JSON has no `secrets_sync`,
because that setting is still on. Without `--json`, status says either in a line that
starts with `saved keys:`.

If the vault has a saved Model Catalog copy, status also reports its
`catalog_copy_rates_version` and `catalog_copy_age_ms`. JSON includes
`catalog_copy_fetched_at_ms` and `catalog_copy_confirmed_at_ms`; age is measured
from the last successful fetch or confirmation of the same version. After a
vault restart or when read offline, the fetch time is used until the running
vault confirms the version. More than 24 hours without a confirmation, or a time in the
future because the clock was wrong, adds
`catalog_copy_stale` (in JSON, a member of `notices`). This is not a degraded
vault: it still uses the saved copy. Check that the Model Catalog module is
running and answering. The vault fetches prices when the version changes or
the last fetch is more than 24 hours old. A claim can come into effect without
a version change. Once a fetch is due, a status reply alone does not confirm
the copy; the prices fetch must succeed.

Model Catalog can withdraw data it has already served. It records this in
`fusiform/catalog-trust.json`, next to the vault's data directory, and the vault
checks that file before using the saved copy. If the file says the data was
withdrawn, belongs to another trust period or cannot be read, listings omit the
billing answers that came from Model Catalog, and status omits the
`catalog_copy_*` fields. The vault fetches the prices again on its own. Billing
overrides, logins, tokens and secrets are not affected.

An older Model Catalog writes no such file. The running vault then uses the
saved copy once Model Catalog has answered a status request, and keeps using it
during an outage. Commands that read the store without the daemon cannot ask, so
they show only overrides while the file is missing. After a downgrade to an
older Model Catalog, the vault waits for freshly fetched prices. If the last
thing it saw was a withdrawal, a downgrade does not end it, even after a restart:
only a Model Catalog that reports its data as verified does.

When the daemon is running, `fleet_recovery_key_id` is the public fingerprint if
at least one verified peer reports an id and no verified peer reports a different
id. Otherwise it is `null`. `fleet_recovery_key_conflict` is `true` only when
verified peers report different ids. A peer reporting that it keeps no key does
not affect agreement or conflict. `fleet_recovery_key_known` is `true` only after
the hub snapshot is complete and every paired computer has a verified report,
with at least one paired computer. Unbound computers and older vaults that
have not reported keep it `false`; phones and apps do not count. The value can
return to `false` after losing the hub connection or when pairings change.
Offline, these fields are always `null`, `false`, and `false`; older live vaults
that omit the new member also show `fleet_recovery_key_known: false` in the CLI.
None carries the recovery key itself. If this vault keeps no key, the text view and the
health detail say to use the key with the fleet id here, and name the import command.
Without a fleet id they say to create a key. The text view also warns if the fleet id
differs from a key kept locally, or if the verified peers disagree.

`status` reports the same health the supervisor probes:

| status | meaning | what to do |
|--------|---------|------------|
| `ok` | store readable, lease held, no credential needs action | — |
| `degraded` | serving, but a credential needs re-authentication, is corrupt, has a token ending soon, or couldn't be renewed for more than a day | [sign in again before the end date](#claude-sign-in-again-before-the-token-ends) or [repair the named credential](#8-repair-or-retire-a-credential) |
| `failing` | the store is unreadable, **or** this daemon lost write authority to a newer instance, **or** its background health refresher stalled | check disk and lease; a stalled refresher means restart the module |

For the first ten minutes after its start, the vault stays at `ok` when the only thing to say is
that logins which can't be renewed have reached their end. It names them all the same. An update
by `ck upgrade` would fail otherwise on every computer that has such a login.

If a login couldn't be renewed for more than a day, `ck auth status` names it after
`renewals failing for more than a day:`, with the time of the first failure. The vault
keeps trying, and the line goes away when a renewal succeeds. The service may be down, or
this computer may be offline. If the service works and programs still can't use the login,
sign in again with `--replace`; `ck auth events` shows the errors.

**A request about your account** also makes `ck health` and `ck doctor` report `degraded`,
but not `ck auth status`. They show when somebody asked to add or remove a device, link
another account or delete the account this computer is signed in to. If it wasn't you, stop
it in Alfonso or with the command in the line: `ck account devices list`, or
`ck account delete --cancel` for a deletion. The vault itself neither approves nor stops
anything. It looks about once an hour, and every 5 minutes while a request is open, so the
warning goes away a few minutes after somebody answers the request. It also goes away when
the account is deleted or this computer's key is no longer valid there. If the vault can't read the notices for any
other reason, its health stays as it was, and it tries again after a few minutes, or after a day
if the service refused it twice. One log line under `claustrum.account` gives the
reason. The line `can't tell whether this computer is signed in to an account` with the reason
`machine_file_unreadable` means that `machine.json` in the account folder is there but can't be
read or understood: check that it belongs to you and that only you can read it. If it still says
so, sign in again with `ck account login`.

**A new computer that waits to join your account** gets in by itself after 48 hours if nobody
can approve it. The running vault then finishes the sign-in, so nobody has to type
`ck account login --pair` again. While such a request waits (`enrollment.json` in the account
folder, `~/.local/state/cortexkit/account/`, or `%LOCALAPPDATA%\cortexkit\account\` on
Windows; `connected-devices-request.json` if only Connected Devices is still missing), the vault runs `ck-account login --finish` from CortexKit's `bin` folder: when the
vault starts or the request changes, then every minute for the first half hour and every
10 minutes after that, and a minute after the time that the account service announced. After repeated failures it waits up to an hour. A locked vault
runs nothing until it is unlocked.

Each change is one line in the vault's log,
`~/.local/share/cortexkit/claustrum/logs/claustrum.<date>.log`, under `claustrum.account`:
`looked after this computer's request to join an account`, with `waiting`, `finished`,
`cancelled` or another state. If the line says instead that the `ck account` program isn't
installed, run `ck upgrade`. You never need to delete a file: a request that finished or was
cancelled is left alone until there is a new one. The vault's health doesn't change.

**A degraded vault still serves every healthy credential.** Retired credentials are listed
separately and do not degrade health.

`ck doctor` and the desktop doctor window read the health summary, which names
logins that need signing in again and suggests `ck auth login` as the next step. A
suggestion with literal `<provider>` or `<id>` needs those
values filled in. `ck auth usable` in its place means that the id doesn't tell which provider
the login is from; that command says how to sign in again. Check that login supports the credential's actual kind before replacing it:
the health probe can match the ID to a login provider, but it does not read the stored kind.
Credentials that can't be read must be added again. Doctor shows up to three IDs per group, and
may show fewer in a long report. Use `ck auth list` to see the full inventory.

The supervisor logs every non-ok probe. **Strip the colour escapes before searching that
log**, or field-name patterns match nothing and return a confident zero:

```sh
sed -E 's/\x1b\[[0-9;]*m//g' ~/.local/share/cortexkit/run/subc.log \
  | grep 'module reported non-ok health' | grep 'module_id=claustrum'
```

Without the `sed`, `status=` never appears as literal bytes (on disk it is
`status\e[0m\e[2m=\e[0m`). The log is shared and interleaved across every supervised module,
so require both terms on one line.

### Is anything unrecoverable?

The health probe reads metadata only; it never opens an envelope. `ck auth list` doesn't say
whether a record's contents still work. One tool answers whether every record can still serve, by decrypting each record in memory:

```sh
ck auth usable
ck auth usable --data-dir /srv/vault --key-path /etc/cortexkit/master.key
```

It is safe against a running vault: a read-only connection, no lease, nothing written. It
scores **stranded**: a record holding neither a usable access token nor refresh material, so
no `get` can recover it without a re-login. It deliberately does not score access-token
expiry, which is the routine state of a healthy credential. It also flags an identity that
renders a value while resolving nothing (an email with no account id). `stranded: 0` is the
expected reading.

A login or key that is signed out (`retired`) or damaged (`corrupt`) is shown as `not in use`
and counted apart, because the vault gives it to no program. For a login that can't be renewed,
`usable` takes the provider from the record itself. If the id names another provider, or none,
it gives a sign-in command for a new id and never one with `--replace`: that would put another
provider's login where programs read this one. `ck auth list` and the health probe don't open
records. For them the vault keeps the name of the record's renewal adapter in the open (the
column `refresh_adapter` of `credentials`). They use it to tell whether a login is over at its
end date and whether its id is right. If it isn't, or the vault hasn't looked yet, they name no
provider and point to `ck auth usable`. A login whose id names another provider has no end date
in the lists, because other programs know only the id.

---

## 8. Repair or retire a credential

| situation | command | effect |
|---|---|---|
| a credential is `needs_reauth` and the provider really refused it | `ck auth login --provider <name> [--id <id>] --replace` | new material, same id, **handles kept** |
| a consumer report latched it but the refresh token may be alive | `ck auth reactivate --id <id>` | clears `needs_reauth`; the secret is untouched |
| stop serving, reversibly | `ck auth logout --id <id>` | state `retired`, every handle revoked, record and audit history kept |
| delete permanently | `ck auth remove --id <id>` | the record, its refresh intent and its handles are gone; audited, not undoable |
| take out of service (lower-level) | `ck auth invalidate --id <id>` | `needs_reauth` and every handle revoked |

A saved key switched off with `logout` stays off on this computer when another of your
computers changes it, even to a new value.

A retired credential does not degrade health. `login --replace` or `reactivate` normally
brings it back; consumers need freshly minted handles because `logout` revoked theirs.
For a sign-in blocked by computer replacement, follow the steps below instead.

At a terminal, `ck auth logout` without flags offers a searchable picker of active and
`needs_reauth` credentials, then asks for confirmation (default No). The picker leaves out
retired or corrupt records and vault-held signing and key encapsulation mechanism (KEM)
keys; use `--id` to log out a key deliberately. `--id <id>` or `--provider <name>` logs out
without prompting, including at a terminal. Without a terminal, one of those flags is
required.

### This computer was replaced

When Connected Devices reports that this computer was replaced, the vault stops serving
and renewing its local provider sign-ins, even ones that cannot renew. It also refuses new
provider sign-ins, imports, pastes and reactivation while the hold lasts. Saved static keys,
account-machine keys and GitHub App mints keep working. Ordinary removal from an account
is not replacement. Restarting, signing back into the account or changing accounts does not
clear a hold the vault has saved.

If the vault says “This computer was replaced. Keep it as a new computer before signing in
again.”, open Connected Devices on **this computer**. If it offers to keep this computer
as a new one, choose that option and complete the identity check. That allows new sign-ins
here; it does not re-enable the old ones. For a blocked old sign-in the vault then says
“Sign in again on this computer.” Do not use `ck auth reactivate` to try to bring back the
old token.

If that option is unavailable, the alternative is to restore portable contents through
the supported restore flow on a fresh computer **once that separate feature ships**. Do not
reuse the held store. The portable flow will not bring over the old vault database, the
hold ledger, permissions or identities. A database copied by hand still belongs to the
original vault; wherever it opens, its hold and old-sign-in fence still apply.

**Limits to know:**

- An offline computer, or one that has not learned that it was replaced, has no protection
  against that replacement. This includes the time before first contact while Connected
  Devices is temporarily unavailable. The vault learns from the running Connected Devices
  module when it advertises `replacement/v1`, even with login sharing off.
- A pending hold is lost if the vault process ends before its write succeeds. Only committed
  holds survive a restart; the vault needs the next snapshot to learn the unsaved state again.
- If the first notice already says the computer was kept, the vault still parks the sign-ins
  it finds, including valid ones made since the replacement. Sign in again to get a new
  token. If the provider returns the identical old token, the vault refuses it until the
  provider issues a different one.
- The account service guarantees strictly increasing replacement times (`at_ms`) per
  account and computer key, not across accounts or after a service rollback.
- If you import or paste a token the provider issued later to another computer, the vault
  cannot recognize it as belonging to the old sign-in without its old identity. Nor can
  it recognize the token of a sign-in that was never readable before its row was removed.
- If the vault cannot read the hold ledger at startup, a sign-in whose renewal was
  interrupted answers `needs_reauth` until a later start can read the ledger. If newly
  renewed tokens cannot be saved within the vault's retry window (up to 10 seconds), they
  are lost; sign in again to get new tokens once the hold permits it.

See also [whole-store restore](#verify-the-restored-vault) and
[what happens to an open move](#move-a-sign-in-to-another-computer).

### A consumer report put a credential in `needs_reauth`: try `reactivate` first

A consumer report is a claim about a served token; it says nothing about the refresh
material, and the two die independently. The vault also cannot interpret a provider
status: GitHub returns 403 both for a missing permission and for a rate limit, and other
providers use 403 for an entitlement lapse. So a report can kill a working credential.
Check whether the vault's own refreshes were healthy:

```sh
sqlite3 "file:$DATA_DIR/store.db?mode=ro" \
  "SELECT datetime(ts_ms/1000,'unixepoch','localtime'), op
     FROM audit_log WHERE credential_id='<id>' ORDER BY seq DESC LIMIT 8;"
```

A `refresh_commit` shortly before the report means the refresh token was alive then, and a
re-login is the expensive repair for a verdict that may be wrong:

```sh
ck auth reactivate --id <id>     # clears needs_reauth, does NOT touch the secret
```

This is self-correcting: the vault re-verifies on next use, so a credential that really is
dead returns to `needs_reauth` on its own and the wrong guess costs one failed request. It is
refused for `corrupt` records, where the vault checked its own bytes. A token key, such as an
App Store Connect key, is the exception: it comes back from any state if its stored fields
still open. If `reactivate` is
followed within minutes by another report at the new version, the credential is genuinely
dead and `login --replace` is the repair.

A 401 report at the **current** `record_version` against a **refreshable** credential does
not latch anything: it marks the token stale and the next `get` refreshes it. Only the
provider's `invalid_grant` latches `needs_reauth`. Static credentials have no recovery path,
so a report latches them immediately. Token keys are different: a 401 only drops the tokens
made so far, and the next read makes a new one. The key stays in service. If an App Store
Connect key keeps failing, check the computer's clock before you replace the key.

---

## 9. Audit and diagnostics

### `ck doctor`

`ck doctor` checks the default vault directory without talking to the daemon. Unless a vault
is running and open, it also looks whether the vault could get its key now. The vault reports on-disk findings; use `ck health claustrum` for live state.
It can read a stopped vault, including committed changes left in its write-ahead log
after a crash, without changing any files. `ck doctor --full` adds a SQLite quick check
when the store can be read. Neither mode waits for a running vault or applies repairs.

If the vault stops after an update and `ck health claustrum` reports only a crash,
run `ck doctor` and check `ck module logs claustrum --lane stderr`. The service logs the
exit code separately from the vault's startup error. If the store is newer than the
program, update the program. Do not copy an older database over your current one.

| Finding | What it means and what to do |
|---|---|
| `data.permissions` | The vault folder, `recovery/` in it, or one of their files is not owner-only. On macOS and Linux, run `chmod -R go-rwx` on the folder shown. On Windows, use Security / Advanced to ensure only the owner has access and disable inheritance. |
| `key_name.not_current` | The protection of the key's name is out of date for this scoped vault. Restart the vault. If `machine-id` is missing or damaged, restart the CortexKit service instead. Send a doctor report if the finding stays. |
| `key_name.unreadable` | The `vault-key-name` record is unsafe. This is a warning if a selected `key-source` still supplies the scope, otherwise an error. If rights are wrong, make the file readable only by you. If `machine-id` is missing, start the CortexKit service. For any other cause, send a doctor report and don't delete the record. |
| `key_source.not_this_computer` | The `key-source` record doesn't belong to the computer named by `vault-key-name`. For a keyed store, run `ck auth recover`. Only if doctor confirms the store was never keyed, move `key-source` out of the vault folder and run `ck auth bootstrap`. If doctor couldn't check, run `ck auth key status` for the next step; don't remove the record. |
| `key_source.unreadable` | The `key-source` record is unreadable or malformed, or was written by a version this vault can't read. Run `ck auth key status` and send a doctor report. An absent record alone is not a finding. |
| `key.missing` | The vault can't find a key that opens it, also while its module runs and waits for the key. The finding says the same as the vault's health: usually `ck auth recover`, or put the key file back. The module needn't be stopped. |
| `key.store_unavailable` | The Linux keyring or Windows Credential Manager is locked or doesn't answer. Unlock it; a running vault then opens by itself. |
| `store.in_use` | The store is or may be in use, for example by the running vault or an offline `ck auth` command holding its writer lease. Doctor skips it; use `ck health claustrum` for live state, or stop the vault and check again. |
| `store.not_checked` | Doctor could not safely read the store without changing files, or could not tell whether the store was in use. The finding says why; it is not an integrity result. |
| `store.newer_than_program` | The store was migrated past this build's newest migration. Run `ck upgrade` to install the newest release. |
| `login.needs_reauth` | The listed sign-ins need replacement. Run each `ck auth login --provider … --id … --replace` command shown in the evidence. An entry with only an id is a login whose id doesn't tell its provider: `ck auth usable` says how to sign in again. |
| `refresh.intent_left` | The vault stopped during a refresh. On the next start it reconciles the intent and may require signing in again. Use the login command shown for the interrupted refresh. |
| `login.shared_unread` | Your other computers share logins that this version of the vault can't read. They are missing here, or their copy is out of date. Run `ck upgrade`; the updated vault takes them from the same list, and nothing has to be sent again. |
| `store.corrupt_rows` | Some credential records are quarantined. Replace a signing key with `ck auth mint-signing-key --id <id> --replace`, put a new API key with `ck auth put --replace`, or sign in again with `ck auth login --replace`, keeping the existing credential id and handles. |
| `store.corrupt` | A full check found that SQLite could not verify the stopped store. Send a doctor report before changing anything. Keep the vault stopped when restoring a known-good copy; see [Restore the vault](#restore-the-vault) if the copy needs its master key recovered. |

If database damage keeps the vault from starting, it stays listed but refuses every
request. Its health says it can't open the database. The vault doesn't repair or replace the
file. Run `ck doctor` before you change anything. Stop the vault and put back a good copy
from a disk backup. If that copy needs its master key recovered, use `ck auth recover` with
its recovery key. Recovery opens a good copy; it doesn't repair damaged data. Start the
vault again to open the restored copy. If the vault was already waiting for its key,
it keeps checking and can notice a restored copy without a restart.

### Verify the audit chain

Every durable mutation is recorded in a tamper-evident, HMAC-keyed audit chain.

```sh
ck auth verify-audit         # audit chain only
ck auth verify-audit --store # SQLite and the audit chain in one live snapshot
ck auth audit                # list audit entries
```

`verify-audit` takes no writer lease, so it runs against a live vault. Use `--store`
after an unexpected shutdown when you want to check more than the chain. It runs
SQLite `quick_check` and checks the audit chain against the same read-only snapshot,
including committed writes still in the WAL. It reports each check separately and
exits nonzero unless both pass. If a master-key rotation races the check, run it again.

`database check: ok` means SQLite completed its structural check; `quick_check`
does not compare every index with its table. If SQLite reports damage, change
nothing and send a report from [`ck doctor`](#ck-doctor) first. The standalone
module command is `ck-claustrum doctor check --json`.
`database check: could not run` means the check did not
finish, not that SQLite confirmed damage or found the store sound. Neither form
of `verify-audit` can detect missing entries at the end of the chain without an
[independent record of the last entry](#detecting-a-truncated-chain).

Audit outcomes include:

| outcome | meaning |
|---------|---------|
| `audit chain verified: intact` | every MAC chains to its predecessor |
| `audit chain BROKEN at seq N` | the chain fails at N; inspect from there |
| `no master key slot holds the key this vault is sealed under` | wrong key or wrong vault, not tampering |
| `this vault has no audit key` | nothing to verify against; not an empty chain |

`audit` lists entries (seq, op, credential, actor, any alarm, and the payload
hash when the row carries one), lease-free. A flagged row prints its reason in
brackets. Every admin write is flagged `[admin_write]` by design, so scan for
the reason, not the flag: `[fetch_rate_anomaly]` and `[overwrite_without_cas]`
are the detection signals. A `sign` row carries the signed bytes' plain SHA-256
(lowercase hex) as its final column, so an operator script can compare it with
the challenge bytes and use `ck auth sign --audit-seq` to identify the row. An
alarm row is a durable record surfaced on demand, not a live notification.

#### Detecting a truncated chain

The chain is tamper-evident against edits, reorders and inserts, but not against
TRUNCATION: an attacker with write access can delete a suffix and the prefix still verifies.
Detecting that needs an external anchor. The running daemon publishes the global tip in its
health body as `auditSeq` and `auditTipMac`; a witness that records the pair over time
detects truncation. The check is not "the sequence never decreases": a truncation followed by
fresh appends returns the sequence to an old value, and only the MAC at that sequence differs.
The MAC observed at a given sequence must be stable forever.

### Why a credential stopped working

The chain records mutations, not reasons. `ck auth events` answers why:

```sh
ck auth events              # most recent first, 20 by default
ck auth events --limit 100
```

```
WHEN                 CREDENTIAL      KIND                   PRINCIPAL DETAIL     VER  APPLIED
2026-01-01 07:58:09  apikey:openai   consumer_report_latch  -         401        v3   applied=yes
2026-01-01 07:57:50  chatgpt:openai  consumer_report_stale  -         401        v5   applied=no
2026-01-01 07:25:00  oauth:xai       refresh_failed         -         503 status v2   applied=no (62 times, 2026-01-01 06:12:03 to 2026-01-01 07:25:00)
```

`WHEN` is the last time that the event was seen, and the newest comes first. A repeated event
stays in one row, which also gives the count and the first time.

Column widths are measured from the rows, so the header is the only stable way to read a
column. `PRINCIPAL` is `-` on consumer reports because the read surface does not record one.

- A **consumer report** means a consumer spent the token and the provider refused it. The
  status distinguishes a rejected token (401) from a forbidden request (403). The reporter is
  whoever saw the refusal, not whoever caused it.
- **`refresh_failed`** means the vault's own exchange failed. On a transient failure the
  record stays active, so without this row nothing would show the attempt happened.
  If the credential is unchanged, reads already queued behind that exchange get the same
  transient failure rather than each retrying it. A later read can attempt another exchange.
  After `429 status` (too many requests) the vault waits before it asks that provider again
  for this login: as long as the provider's `Retry-After` says, but an hour at most, or 30
  seconds if it names no time. Reads that need a new token meanwhile fail the same way
  without another row here. A new sign-in, a replacement or a restart ends the wait.
- **`applied`** says whether the event changed the credential. `no` on a report means the
  version it named had already been replaced, so the report was correctly ignored; a run of
  those is a consumer working from stale state.

Unlike `audit`, these rows are not evidence: they are not tamper-evident. Each credential
keeps its 64 newest ordinary rows plus its first-use markers, so a flood against one
credential cannot evict another's history. A merged row can represent many events; use
its count and UTC time range rather than counting it as one occurrence. For what
authoritatively happened, read the chain. Two empty results mean different things:
`no authentication events recorded` (nothing was recorded) versus `no authentication-event
table yet` (the store predates the migration; the daemon creates it on its next start).

### The four diagnostic string vocabularies

The vault has four separate string vocabularies that are easy to confuse. They live in
**different tables and columns**. Each list below is checked against the code's enum by the
tests in `crates/credentials-core/src/audit.rs` (`vocabulary_documentation_tests`).

#### `audit_log.op`

**Table:** `audit_log`

**Column:** `op` (TEXT)

Current writes use the closed `AuditOp` enum to name the mutation or chain event.
History can also contain retired values. For example, `recovery_key_words_shown`
recorded when the desktop app displayed the words of a kept recovery key. Its
`payload_hash` holds the public recovery key id, not the words. Existing rows
remain visible in history and can still be verified; no new rows use this value.

| Value | Meaning |
| --- | --- |
| `put` | Create a new credential without replacing an existing row. With `--category`, the same write also appends a `set_category` row. |
| `import` | Import a credential from an external source format. |
| `restore_item` | Create a portable item from another vault's backup. The actor identifies the source vault's key id. |
| `login` | Sign in to a provider, including remote MCP with `--provider mcp --resource <server-url>`, and with `--replace --scope <scope>` to add permissions. |
| `overwrite` | Replace a credential under an unconditional or compare-and-set write path. |
| `sync_resolve` | Keep a live candidate with `ck auth sync resolve` or the desktop app. The target is the selector and the actor includes the kept item id, never its value. |
| `sync_clear_condition` | Acknowledge an unreadable hand-over with `ck auth sync clear --peer <fingerprint> --reason handover_unavailable`. The retained list could not be read, so its items did not move. |
| `flow_pins_carried` | Carry approved flow pins to the new key in the replacement transaction. The target is the entry id; `payload_hash` is a keyed fingerprint over the old fingerprint, the new fingerprint, and the number of automations carried, with the three fields separated by newlines. |
| `set_identity` | Re-seal unchanged credential material with updated non-secret account identity. |
| `set_plan` | Change an operator tier assertion, or clear it atomically when a replacement changes accounts. |
| `set_charge_basis` | Change or clear an API key or gateway billing override; records the old and new basis, with `metered_api:<amount>:<unit>` for either setting that carries an allowance. |
| `set_this_computer_only` | Keep a saved key or agent secret on this computer or allow it to sync again; records `this_computer_only:<credential-id>\|<old 0/1>\|<new 0/1>`, or `this_computer_only:secret:<name>\|<old 0/1>\|<new 0/1>` for a secret. |
| `detected_plan` | Save a changed plan on a long-lived Claude login without changing its token or account identity. |
| `learn_org` | Record the organization observed for the current API-key version without changing the sealed record. |
| `invalidate` | Mark a credential as needing re-authentication. |
| `rotate_master_key` | Re-wrap the vault under a new master key. |
| `recovery_key_change_discarded` | Discard an unfinished recovery-key change without keeping a new key. The pending deletion and audit row commit together; the actor is the repairing CLI or `operator_app:alfonso-desktop`. |
| `recovery_key_transfer_approved` | The giving vault accepted an authenticated approval to transfer a recovery key. It is not a file export or proof of release or import. The actor is `vault`, the alarm is `admin_write`, and `payload_hash` is the exact statement's SHA-256. The target is `recovery-transfer\|<computer>\|<machine_id>\|<recovery_key_id>\|<request_id>\|<card>\|<route>\|<fingerprint>`: the receiving computer's two IDs, the key and request IDs, the card ID encoded as unpadded base64url, the answer route (`phone` or `local_desktop`), and the SHA-256 fingerprint of the approver's key. |
| `refresh_commit` | Commit new tokens from a vault-owned refresh. |
| `credential.installation_token` | Release a checked GitHub clone token to `reserved:entorhinal`. The target is `opaque:cortexkit-github\|<installation_id>:<repository>`. No token or payload hash is stored. |
| `github_app.relay_slot_open` | Record a confirmed GitHub App relay slot open; the payload holds a keyed digest of the slot. |
| `github_app.create_complete` | Record a committed GitHub App creation, including its attestation and any webhook companion; the payload holds a keyed digest. The initial relay PUT adds no row. |
| `github_app.installed` | Publish an App after GitHub confirms installation. The visibility change commits with this audit row; repeated checks don't add a row. |
| `github_app.relay_retry` | Record a confirmed retry of the existing relay slot; the payload holds a keyed digest. |
| `github_app.owner_record` | Historical only. An earlier vault recorded a hand-saved GitHub App's owner from signed bot policy. The target is the App and the actor ends in `/owner:<Fonso id>`. |
| `account.backup_enable_token` | Issue a backup-enable token after the person confirms. Records the reserved principal and audience, not the name or token. |
| `github_app.webhook_rotate` | Record a committed rotation step (stage the candidate, record relay confirmation, or promote after the GitHub update); the payload holds a keyed digest. |
| `gh_binding_change` | Historical only. An earlier vault recorded the operator's signed GitHub binding change. The subject is `gh-binding\|remove\|<repo>`, `gh-binding\|move\|<repo>`, or `gh-binding\|app\|<agent>`. |
| `report_auth_failure` | Record a consumer report that changes credential state. |
| `report_condition` | Set or replace a provider login condition without changing credential state. |
| `clear_condition` | Remove a provider login condition on consumer or operator request. |
| `remove` | Permanently remove a credential row while retaining its audit history. |
| `reactivate` | Clear `needs_reauth` without changing the stored secret. |
| `mint_handle` | Mint a capability handle for a credential. |
| `revoke_handle` | Revoke one or all capability handles for a credential. |
| `fetch_anomaly` | Record a read-surface fetch-rate or enumeration anomaly. |
| `grant_create` | Create a principal-scoped exact or category operation grant. |
| `grant_revoke` | Revoke a principal-scoped exact or category operation grant. |
| `access_request` | Store a desktop access request (`operator.request`): a plugin enrollment or a `read`/`list` grant awaiting a signed approval, or an already-live grant answered at once. The target is the vault-minted request id and the actor is `operator_app:alfonso-desktop`. Nothing is granted. |
| `access_approval` | Record the approval of a desktop access request (`access.approve`). The target is the request id and the actor is the approver, `fed-phone:<fingerprint>` or `desktop_confirmed:fed-computer:<32 hex>` (`desktop-development` in rows an older vault wrote for an approval without a device key); the op's own `enroll_approve` or `grant_create` audit rows, and the new enrollment's `approved_by`, carry the same actor. A refused or failed decision, an identical resend and a decline add no row. |
| `declaration_seen` | Replace a module's last-seen declaration; `payload_hash` is lowercase-hex SHA-256 of the stored `grants_json` bytes. |
| `settings_refs_seen` | Replace a module's last-seen settings revision or reference list; `payload_hash` is lowercase-hex SHA-256 of the stored `refs_json` bytes. |
| `enroll.approve` | Approve a pending enrolled-consumer incarnation. |
| `enroll.label` | Set or clear a live enrollment's display name. |
| `enroll.deny` | Deny a pending enrollment request. |
| `enroll.revoke` | Revoke one enrolled-consumer incarnation. |
| `enroll.rotate` | Rotate a live enrollment token at its current generation. |
| `enroll.reissue` | Operator-reissue a replacement enrollment token. |
| `category.migrate` | Record migration 10's audited category backfill. |
| `approval` | Record an approver's approval of the exact artifact bytes identified by a hash. |
| `broker_action_request`, `broker_action_approve`, `broker_action_issue` | Historical only. Older vaults recorded a request, its approval and each token release, respectively. All three target the GitHub App credential id and remain readable after upgrades. |
| `broker_action_withdraw` | Historical only. A pending bot action request was withdrawn at the policy migration switch. The target is `broker-action\|<request_id>`; the payload hash is the statement SHA-256. |
| `seal` | Record one `credential.seal` (auth-mode HPKE under a vault-held KEM key) before its ciphertext is returned; `payload_hash` is a keyed fingerprint of the plaintext. |
| `remote_issue` | The home issued an access token to a member; durable dedup bounds this to one row per member, credential, home version and encrypted material. |
| `transfer_out` | Commit a sealed outgoing transfer before delivery; resuming it adds no second row. |
| `transfer_in` | Accept a sealed transfer and create or replace the local static credential atomically. |
| `transfer_reject` | Reject a pending transfer, or abandon an outgoing envelope because its sender key was replaced, or because its key was deleted or got another value. |
| `login_move_out` | A sign-in began its way to another computer's vault; from here on this vault renews it no more. The actor is the person who asked. |
| `login_move_in` | This vault took a sign-in from the vault named as actor, and renews it from here on. |
| `login_moved` | A sign-in that left is now a copy; the actor is the vault that holds it. Also written when a store from before the move learned of it from that vault's list. |
| `login_move_cancel` | A move was stopped. On the vault that would have taken the sign-in, the row has no target, and a delivery of that move is refused from then on. |
| `member_grant_create` | Grant `remote_read` or `transfer_deliver` to a member at its current pairing id. |
| `member_grant_revoke` | Revoke a member grant. |
| `remote_add` | Create a remote record with a new incarnation, without persisting its access token. |
| `remote_remove` | Remove a remote record and its local metadata. |
| `federation_gate_set` | Change the live federation member-mapping setting. The actor `vault` means that the vault turned on a switch nobody had set, [at a start](#switches-the-vault-turns-on-by-itself). The same holds for the rows of the five `secret_*_set` switches there. |
| `federation_self_set` | Set the vault's own canonical member id. |
| `fleet_key_create` | Vault bootstrap creates a missing record-signing, epoch-wrap, bus-seal encryption or ck-bus signing key; target is the credential id, with no payload. |
| `fleet_epoch_mint` | Create one pending epoch and return its member wraps; no target or payload. |
| `fleet_epoch_commit` | Make a matching pending mint current, retiring the previous current epoch; no target or payload. |
| `fleet_epoch_discard` | Delete a matching pending mint and retain its discard receipt; no target or payload. |
| `fleet_epoch_import` | Import authenticated epoch keys or grow their stored holder sets; no target or payload. |
| `fleet_epoch_wrap_for` | Export held epochs in a join wrap, including successful retries; no target or payload. |
| `fleet_removal` | Append one previously unseen member/removal-id pair; no target or payload. |
| `fleet_removal_ended` | End one recorded removal, because the computer is back in the account; no target or payload. |
| `fleet_name_current` | Give the unnamed fleet its id and move its epoch and removal rows; no target or payload. |
| `fleet_adopt` | Make the held fleet current; no target or payload. |
| `fleet_begin` | Set the named fleet aside as the held one and make an unnamed, empty one current; no target or payload. |
| `fleet_drop` | Delete the held fleet's epoch and removal rows, keeping removal receipts; no target or payload. |
| `fleet_desktop_key_register` | The trusted local desktop registers its proven fleet key; no target, payload hash is the new public key's SHA-256 fingerprint. |
| `fleet_desktop_key_replace` | The trusted local desktop replaces its fleet key after proving the new key; no target, payload hash is the new public key's SHA-256 fingerprint. |
| `fleet_desktop_key_remove` | The trusted local desktop removes its held fleet key; no target, payload hash is the removed public key's SHA-256 fingerprint. |
| `fleet_computer_removed` | Connected Devices said that this computer was removed from the person's CortexKit account, so permissions given for all their computers stop counting here until it returns, and so do those for one use or a day that were given here for a secret; no target or payload. |
| `fleet_computer_returned` | Connected Devices no longer says that this computer was removed, so those permissions count again; no target or payload. |
| `computer_replaced` | Connected Devices reported that another computer took this computer's place. The vault stops using its provider sign-ins. No credential id; the keyed payload hash covers the replacement id followed by `replaced`. |
| `computer_kept` | The person kept this computer as a new one. New sign-ins are allowed, but previous sign-ins stay blocked. No credential id; the keyed payload hash covers the replacement id followed by `kept`. |
| `approver_key_create` | The trusted local desktop had the vault make this computer's approval key; no target, payload hash is the public key's SHA-256 fingerprint. |
| `approver_key_sign` | The vault signed one approval text after the person answered "Verify it's you" at this computer; no target, payload hash is the SHA-256 of the signed bytes. |
| `approver_key_delete` | The trusted local desktop had the vault destroy its approval key; no target, payload hash is the public key's SHA-256 fingerprint. |
| `approver_tap_key_create` | The trusted local desktop had the vault make this computer's key for everyday permissions; no target, payload hash is the public key's SHA-256 fingerprint. |
| `approver_tap_key_delete` | The key for everyday permissions was destroyed, by the trusted local desktop or because this computer's approval key was removed or replaced; no target, payload hash is the public key's SHA-256 fingerprint. |
| `approver_tap_signed` | The vault signed one everyday permission after a press, without "Verify it's you"; no target, payload hash is the SHA-256 of the signed bytes. |
| `secret_deposit_key_create` | Vault bootstrap creates the dedicated deposit key; target `kem:secret-deposit:1`, payload fields: key id. |
| `secret_phone_gate_set` | Operator changes the phone mapping gate; no target, payload fields: enabled. |
| `secret_dev_desktop_approvals_set` | Not written any more. An older vault recorded here that its operator allowed or refused desktop approvals without a device key; no target, payload fields: enabled (`true`/`false`). |
| `secret_basic_auth_set` | Operator changes the Basic sign-in creation gate; no target, payload fields: enabled (`true`/`false`). Repeating the stored setting writes no audit row. |
| `ssh_key_agent_allow` | Operator replaces the destinations where Fonsos can use a signing key for SSH; target is the credential id, payload is the keyed fingerprint of the resulting enrollment JSON. |
| `ssh_key_agent_deny` | Operator clears SSH enrollment for Fonsos; target is the credential id, payload is the keyed fingerprint of JSON `null`. |
| `secret_home_set` | Operator sets or clears `secrets.home_member`, the vault that holds Fonso secrets; no target, payload fields: the stored value (`self` or a member id), or empty when cleared. |
| `secret_phone_register` | Phone registers create-only keys for the current pairing; target `secret-phone\|<fp>`, payload fields: pairing id, deposit public key, approval public key. |
| `secret_phone_replace` | A paired desktop, or a phone whose Connected Devices row says `attested_by: "android_key"`, replaces keys after proof moves to a new approval key; target `secret-phone\|<fp>`, payload fields: pairing id, old approval public key, new deposit public key, new approval public key. |
| `secret_store` | Phone or operator stores a secret; target `secret\|<name>`, payload fields: kind, incarnation, sealed scope fields, and the deposit id for a phone deposit. The operator's `ck auth secret put` payload omits the deposit id, because there is none. |
| `secret_grant_create` | Phone approves a grant; target `secret\|<name>`, payload hash is the SHA-256 of the exact accepted envelope bytes. |
| `secret_edit` | An approved local edit changes a saved secret's websites, value, or both. Target `secret\|<name>`; the payload uses the resulting incarnation and revision, never the material or a digest of it. |
| `secret_delete` | Phone or operator deletes a secret; target `secret\|<name>`, payload hash is the phone envelope SHA-256, or framed incarnation and request id for the operator. For another computer's saved password, the target is `secret\|<name>@<machine id>`. The app deletion records the checked actor and the SHA-256 of the accepted envelope; the terminal deletion's payload fields are kind, machine id and request id. |
| `secret_grant_revoke` | Phone, Cingulate or operator revokes a grant; target `secret\|<name>`, payload fields: grant id, incarnation. |
| `secret_grant_expire` | Vault sweeps an expired Fonso grant on an admitted Fonso use or a phone list, not on a flow release. Expired grants are never usable. Target `secret\|<name>`, payload fields: grant id, incarnation, expiry as u64 LE. |
| `secret_first_release` | Sender module first exercises a grant; target `secret\|<name>`, payload fields: grant id, incarnation. The grant's `first_released` marker, not prunable diagnostics, deduplicates this transition. |
| `secret_local_release` | Release a sudo password; target `secret\|<name>`, payload fields: grant id, incarnation, canonical JSON object containing `program`, `use` and `target`, and the asking member id when forwarded. |
| `secret_ssh_sign` | Sign SSH userauth data with an enrolled key; target is the bare signing-key credential id. Payload fields: grant id, incarnation, canonical JSON object containing `program`, `use` and `target`, lowercase hex of the keyed payload fingerprint of the signed bytes, and the asking member id when forwarded. |
| `secret_quarantine` | Vault flips an active secret to corrupt after an authenticated-scope mismatch; target `secret\|<name>`, payload fields: incarnation. Failed flips remain opaque. Master-key rotation records corrupt secrets under `rotate_master_key`, with no separate quarantine row. |
| `secret_permission_switch` | The vault's secret permissions moved from `forwarded` to `fleet`; target `secret-permissions\|operator\|<run id>` after `ck auth secret switch start`, or `secret-permissions\|automatic\|<run id>` when the vault moved by itself. Payload fields: `fleet`, `operator` or `automatic`, run id. |

For SSH grants, `secret_grant_create`, `secret_grant_revoke` and
`secret_grant_expire` name the bare signing-key credential id instead of a
`secret\|<name>` target. Local-use releases and signatures audit every use, including
uses under remembered grants; they never use `secret_first_release`.

Secret grants are also visible through the `permissions/v1` provider. Cingulate uses
`permissions.list` and `permissions.revoke`; the local operator uses those operation
names inside the existing MAC-authenticated `admin.op` body with `v: 1`. A plain Direct
permissions call is refused. Listing returns live grant metadata only, never usernames
or material. Revoking access needs no phone signature and records the
calling actor (`fed-phone:<fingerprint>`, `reserved:cingulate`, or `route-admin`).

The `set_category`, `set_providers`, `deposit_cookie_create` and `deposit_cookie_replace` ops
and their target formats are specified in [the wire contract](wire-contract-v1.md).

Federation chain rows keep the existing HMAC-chain format. Their actors and payload hashes
are specified in [the federation wire contract](wire-contract-v1.md#14-federation-between-computer-vaults).
For `remote_issue` and forwarded `report_auth_failure`, the actor is the authenticated
member (`fed-computer:<32 lowercase hex>`), never `reserved:callosum`. Transfer actors name
the counterpart: receiver on `transfer_out`, sender on `transfer_in`, and sender on a
receiver-side rejection or receiver on an abandoned outgoing row.

#### `audit_log.alarm`

**Table:** `audit_log`

**Column:** `alarm_reason` (TEXT), paired with the `alarm` (INTEGER 0/1) flag

`op` says what the entry records; an alarm reason says why that entry was flagged. The
`alarm` column is only the presence flag; the strings below are stored in `alarm_reason` and
come from the closed `AlarmReason` enum. Do not combine this list with the `op` list:

| Value | Meaning |
| --- | --- |
| `overwrite_without_cas` | An existing credential was overwritten without a compare-and-set guard. |
| `fetch_rate_anomaly` | A connection's credential-fetch rate or spread crossed the anomaly threshold. |
| `admin_write` | An administrative write occurred; admin activity is always flagged. |
| `reconcile_hash_mismatch` | Startup reconciliation found a stored refresh token hash that disagreed with its dangling intent. |

#### `auth_events.kind`

**Table:** `auth_events`

**Column:** `kind` (TEXT)

These values come from the `AuthEventKind` enum. This table is a separate, prunable
diagnostics table, not the tamper-evident audit chain:

Consecutive observations for the same credential or diagnostic subject share a row when
their kind, detail, provider status, reporter source, version, applied flag and principal all
match. The row keeps the first observation's time and tracks the last time and number of
occurrences. `ck auth events` lists rows newest-first by first observation, and shows the
count and time range for merged rows. A single row can represent many attempts.

The vault keeps the newest 64 ordinary rows per credential or subject. `scoped_first_use`
markers do not count toward that cap: one row per credential, principal and operation
is retained until the credential is removed. Reaching the ordinary cap is a warning that
older rows may have been discarded, not proof of when the window began.

The daemon logs a refresh outage once at onset (with the first error kind) and again on
the first successful refresh commit (with the duration and number of failed attempts).
The active outage survives daemon restarts and does not depend on diagnostic retention.

| Value | Meaning |
| --- | --- |
| `refresh_failed` | A provider refresh attempt failed without producing a committed replacement. |
| `stale_nonrefreshable_latch` | A login that can't be renewed was latched as `needs_reauth`: after a stale report. The detail `token_ended` is in rows of v0.6.0 and earlier only: that version also latched a login at its known end. |
| `consumer_report_stale` | A consumer report marked a refreshable credential stale for its next read. For a login from another of your computers, the detail is `forwarded_to_home` when the report went on to that computer, and `stored_not_sent` when it stayed here because the time was over or there was no connection. |
| `consumer_report_latch` | A consumer report immediately latched a non-refreshable credential. |
| `consumer_report_condition` | An admitted consumer condition report with its applied or unapplied outcome. No detail. |
| `consumer_clear_condition` | An admitted consumer condition clear with its applied or unapplied outcome. No detail. |
| `scoped_read_refusal` | A principal-scoped read was refused; `detail` names the internal refusal reason. |
| `scoped_first_use` | The first time a principal used a grant over a credential. For a program on this computer it is recorded before the credential is renewed or fetched, so it doesn't say that the read worked. For another of your computers it is recorded after the token was sealed for it. Written at most once per (principal, credential, operation), and a failure to write it is ignored. So a missing row doesn't prove that the grant was never used. |
| `reconcile_needs_reauth` | Startup reconciliation forced a credential to `needs_reauth`. |
| `github_app_permissions_changed` | A successful GitHub App mint observed changed installation permissions. |
| `stale_refresh_deferred` | A read found a consumer's stale mark but served the current token without refreshing, because that version was written less than `REPORT_REFRESH_COOLDOWN_MS` (60 s) ago. Written at most once per credential version, so one row stands for every held-back read in that window; `record_version` names the version that kept serving. The mark stays set and the first read after the window refreshes. |
| `enrollment` | A bounded enrollment proposal, poll, or expiry diagnostic under a fixed `auth.enroll_*` subject. |
| `secret_forward` | On a vault whose secret home is another member: one secret call (`secret.use`, `secret.request_flow_approval` or `secret.revoke_flow_grants`) this vault forwarded to the home. `detail` is the outcome code the local sender got (`approval_required`, `revoked`, `invalid_params`, a §15 refusal code, or a forwarding fault such as `home_unreachable` or `remote_seal_invalid`), never material and never the home's own text. A `released` outcome is written once per (sender, secret), so repeated releases do not keep displacing the rows that explain a failure. The principal is the local sender. The subject is `secret\|<name>` for a call naming a valid secret name, else `secret-use\|unaddressed` (always for `secret.revoke_flow_grants`). |
| `secret_use_refusal` | AFT/Cerebellum refusal during secret-use grammar, scope mapping, or secret/target authorization, or create-only phone-key conflict. Best-effort and never part of a release transaction; failure changes no reply. Details are `grammar`, `limit`, `unmapped`, `coverage`, `unknown_name`, `corrupt`, `sealed_scope`, `kind`, `target`, or `phone_key_conflict`, never a requested path. |

Secret refusal subjects are `secret\|<name>` for an existing secret during secret/target authorization,
`secret-use\|unaddressed` for grammar, scope mapping and unknown names, and `secret-phone\|<fp>`
for a phone-key conflict. Each subject retains at most `AUTH_EVENTS_PER_CREDENTIAL`
(64) rows independently. Deleting a secret removes only `secret\|<name>` rows;
unaddressed and credential diagnostics survive. Credential writers reroute every
caller-derived id containing `|` to `credential.invalid_id`, so they cannot trim a
secret's diagnostics. Non-sender caller admission failures and invalid approval
replies (`approval_invalid`) write no refusal diagnostic.
The sender principal kind is `reserved`, id `aft` or `cerebellum`. Phone conflicts
use principal kind `phone`, id `fed-phone:<fp>`; this identifies the authenticated
phone, not the callosum transport.

**Retired values you may still meet in the data.** The table above lists what the code
writes; the table on disk also holds what older binaries wrote, and it is never rewritten:

| Retired value | What it was |
| --- | --- |
| `consumer_report` | The single kind that preceded the stale/latch split: a consumer report of an auth failure, before the vault distinguished "mark stale so the next read refreshes" from "latch immediately". Superseded by `consumer_report_stale` and `consumer_report_latch`. |

Other unknown kinds may appear (a future retirement, a test-harness fixture). Treat them as
diagnostics, never as audit operations or alarm reasons.

**Before reading a missing row as evidence, ask whether the path could have completed without
writing it.**

```
CAN THE PATH THAT WOULD HAVE WRITTEN THIS ROW COMPLETE WITHOUT WRITING IT?
  no   -> absence is a STATEMENT
  yes  -> absence is a SILENCE
```

`auth_events` records a consumer report whether or not its version matches. Check the
row's count and retained window before inferring which reports arrived. The attributed
`audit_log` row is written only when the
version gate passes, so its absence is a silence: it is missing for every `applied=no`
report, which are exactly the reports worth tracing. Local consumer reports record the
observed principal when present (`direct`, `reserved`, `unverified` or `enrolled`), or NULL
when none is observed; home-side forwarded reports identify their member. An absent
audit row does not rule out a report that left the credential unchanged.

**Member principal.** Federation diagnostics use principal kind `member` and the canonical
`fed-computer:<32 lowercase hex>` id for member refusals and forwarded reports.
Do not attribute those rows to the `reserved:callosum` transport principal. Requester-side
diagnostics can name remote credential ids even though those ids have no local credential
row; `auth_events` has no credential foreign key.

#### `auth_events.reporter_source`

**Table:** `auth_events`

**Column:** `reporter_source` (TEXT, nullable)

A consumer-asserted, unverified claim about where the reported failure was observed. It is
separate from `detail`, which records what the vault observed. The vault accepts only this
closed vocabulary; any other wire string becomes `unrecognised`, and the original string is
never stored:

| Value | Meaning |
| --- | --- |
| `direct` | The consumer saw the provider status on a direct response. |
| `relay_status_field` | The consumer read a structured status field from a relay error event. |
| `relay_message_parse` | The consumer recovered the status by parsing relay message text. |
| `unrecognised` | The consumer supplied a source outside the vault's named vocabulary. |

`NULL` means the report predates this column or the consumer omitted the optional field; it
is normal, not invalid data, and differs from `unrecognised`.

### Reading the store directly

To inspect a running vault, or to answer "did that write commit?" from outside, read the
store read-only. This takes no lease and cannot disturb the daemon:

```sh
DB="$DATA_DIR/store.db"

# Recent events. `actor` distinguishes who caused them: `vault` is the refresh engine,
# `route-admin` an operator through the running daemon, `offline-cli` an operator holding
# the lease directly.
sqlite3 "file:$DB?mode=ro" "SELECT seq, op, credential_id, actor,
  datetime(ts_ms/1000,'unixepoch','localtime') FROM audit_log ORDER BY seq DESC LIMIT 20;"

# When each credential last completed a real provider token exchange.
sqlite3 "file:$DB?mode=ro" "SELECT credential_id, MAX(datetime(ts_ms/1000,'unixepoch','localtime'))
  FROM audit_log WHERE op='refresh_commit' GROUP BY credential_id;"

# Write authority: the store's fence epoch against the daemon's lease.
sqlite3 "file:$DB?mode=ro" "SELECT epoch FROM cortexkit_fence WHERE id = 0;"
cat "$DATA_DIR"/*.lease
```

`conn-<N>` in the `actor` or `source` columns is a route channel number, reused as bindings
come and go: it is not a consumer identity. For a consumer-reported invalidation the chain
gives you the credential and the instant, never the reporter; correlate the timestamp
against consumer or supervisor logs.

When filtering invalidations, split on `actor`: `actor = vault` is the provider refusing a
refresh, while `route-admin` or `offline-cli` is an operator stopping the credential on
purpose. They share a row shape.

Rules that keep these reads honest:

- **Use `mode=ro`, never `immutable=1`.** An immutable open skips the write-ahead log, so on
  a live vault it returns a pre-WAL snapshot. `immutable=1` is only for a store nobody is
  writing.
- **`mode=ro` is also what makes the read inert.** SQLite checkpoints on close when the
  closing connection is the last one attached, whatever statements it ran. A plain
  read-write `sqlite3 store.db "SELECT …"` against a **stopped** vault rewrites the main file
  and deletes the WAL.
- **`store.db` without its `store.db-wal` is incomplete, and usually silently so.** The main
  file holds only what was checkpointed. Depending on the SQLite build it either refuses to
  open or opens and answers from an arbitrary checkpointed prefix, and `PRAGMA
  integrity_check` still says `ok`. `-wal` is the load-bearing companion; `-shm` is a
  rebuildable index. Check `ls store.db-wal` before opening a copy.
- **Copy the directory, never the file. And put the copy outside
  `~/.local/share/cortexkit`**, for example in `~/.local/state/claustrum-snapshots/` (mode
  `0700`). A directory copy carries `engram-catalog.json`, the lease file and the
  signed-payloads tree. The backup module discovers stores by reading
  `<data_home>/<child>/engram-catalog.json` one level deep and fails closed fleet-wide on a
  descriptor it cannot match to an enrolled module, so a copy beside the live directory
  stops every module's backup until it is moved.
- **The table is `audit_log` and its timestamp column is `ts_ms`.** A wrong column in a
  `WHERE` clause returns zero rows, indistinguishable from "nothing happened". Check the
  schema before believing an empty result.
- **The chain answers "what happened"; the fence epoch answers only "what is true now".** An
  unchanged fence row is consistent with both a rejected write and a healthy writer that had
  nothing to claim. To ask whether a write committed, read the chain.

### Reading anomalies

- **A lane's silence is only anomalous against its own fetch rate.** `credential.get` is
  demand-driven, so token lifetime says when a token expires, not when a consumer asks.
  Compare a credential's quiet period with its own history of mint intervals, not with the
  token lifetime or with busier credentials. `refresh_failed` observations in `auth_events`
  describe provider calls that failed. Check the first and last times of merged rows, not
  just rows that began in the window, and account for retention or write failures before
  treating silence as proof that no call failed.
- **A refresh rate far above the token lifetime** is the signature of a consumer whose
  `min_ttl_ms` demand is close to that lifetime. The vault records refreshes but not reads,
  so the ratio that names this (refreshes per read) is not computable here. Ask the consumer
  for its per-credential read count rather than adding read recording to the hot path. A
  tight demand drives the ratio toward 1.0.

---

## 10. Backups and restore

The store is enrolled with engram, the fleet's backup module, and captured whole through an
online backup over a `mode=ro` connection, so committed WAL frames are included. The daemon
writes the backup descriptor, `<data_dir>/engram-catalog.json`, at every start from the
constant `ENGRAM_CATALOG_JSON` in `crates/claustrum-daemon/src/lib.rs`; it covers
`store.db`, `signed-payloads/`, `signed-envelopes/` and `recovery/`. A new directory kept
in the data directory needs an entry there, or it is not backed up and nothing warns.

### Keep a recovery key

The recovery key is a random secret shown as 24 words. Once you create it, the vault
keeps it sealed under the master key and writes an encrypted copy of the master key to
`recovery/master-key.<master-key-id>.wrapped` for backup. No plaintext master key is
included, so the backup alone cannot open the vault. Keep the words on paper or in a
password manager, keep a password-protected export with the password stored separately,
or make a passkey file through Alfonso on your desktop or paired phone.

Use the Alfonso desktop app to create or replace a recovery key while the
vault is running and Verify it's you is available. Approve `Create a recovery key`
or `Replace the recovery key` once, then save a passkey file, a password-protected
file, or the 24 words. If the prompt arrives on another device, check the asking
computer's name beside it.
Keep the copy and its id when the app confirms that the key was kept. If the
confirm reply is lost or the app reports an unfinished change, keep both the
new and old copies and follow the stop, wait, start and status procedure above.
If the change is still pending after restart, use the repair below. That
repair voids the new copy from the unfinished attempt. The phone cannot create
or replace a key.

To export an already kept key as a password-protected file, approve
`Make a password-protected file of the recovery key`.

**In a terminal**, use `ck auth recovery-key create` or
`ck auth recovery-key export --to <file>` with the vault running or stopped.
The commands first try the offline writer lease. If the vault holds it, they
use its authenticated admin connection (`--subc`, or connection-file discovery
with the default data directory). With an explicit `--data-dir` and no
`--subc`, a running vault cannot be reached this way and the command exits 3.
Online, create and export each ask you to verify it's you once. If that is
unavailable, exit 8 usually tells you to stop the vault and run the command again.
It doesn't after a timeout (run the command again) or at the safety level Locked
(`app_only`: make the change in the Alfonso app, or lower the safety level there).
With the vault stopped, neither command asks for that check. `--replace`
allows replacing a kept key, including an unreadable one. If there is no kept
key, online `create --replace` refuses with exit 12; offline it creates one.

**One key for all computers.** If the vault runs and knows the recovery key of your other
computers, `create` without `--replace` asks before it makes a second one. The default is
to use the same key: the command then prints the import steps, makes nothing and exits 1.
It doesn't ask with `--format lines`, with `--json`, or when stdin isn't a terminal. It
then creates the key, and stderr says afterwards that the other computers keep another
one. After `--replace`, stderr says which key the others still keep and how to give them
the new one. Exit codes and output on stdout are the same as without other computers. A
stopped vault doesn't know the other computers' key, so the offline command says nothing
about it.

An older running daemon does not advertise support for these recovery ops.
Online `export --to` can send its password before finding out the daemon is
too old. The older daemon rejects the unknown operation in memory; the refusal
names the operation, not the password. Exit 47 means to update the vault or
stop it before rerunning the command.

**Stop the vault module before running `ck auth recover`, importing from words or a file,
or `recovery-key create --replace --discard-pending`.** Keep it stopped until
the command finishes. An import or recovery command that needs the writer
lease exits 3 if the vault holds it; the pending-change repair exits 46.
While the module is stopped, Fonsos that read their model logins from this vault
can't run, so start it again as soon as the command finishes. A Fonso must never
stop the vault in one step and plan to start it in a later one: once the vault is
down, the Fonso may have no model left to run the start.

For example, with the default data directory, choose a new destination outside
the vault directory for either command:

```sh
ck auth recovery-key create --to "$NEW_RECOVERY_FILE"
ck auth recovery-key export --to "$RECOVERY_FILE" --json
```

Run `create` without `--to` at a terminal with stdout unredirected. It shows the 24 words once,
numbered, then `Key ID: <32 hex>`, then a reminder to write the words on paper and
keep them somewhere safe. Once the key is committed it prints `Saved. These words now
recover this vault's key.` (with `--replace`, `Saved. These words replace your old
recovery key.`). Keep the non-secret id with the words. If it prints `Not saved:
<reason>` instead, throw those words away and run the command again. **If neither
appears** (for example, the command exited 45 or was killed), keep the words
until the stop, wait, start and status procedure settles the outcome.

Scripts that drive a terminal can pass `--format lines`. It prints the words on one
line, then `recovery key id <32 hex>` and, on completion, `done <32 hex>` with the
same id. If `done` is missing, check the outcome before discarding the words.
This form still needs a terminal on stdout.

If status still reports an unfinished recovery change after the vault opens, stop the
module again and run `ck auth recovery-key create --replace --discard-pending` against
that vault. The command discards the unfinished change, restoring the wrap for the
previously confirmed key if it can, then starts a new replacement. Save the new words
and confirm `Saved` as for `create`.

The Alfonso desktop app can make both repairs with the vault running. Approve
`Discard the unfinished recovery key change` to discard the change without creating
a key, or `Replace the unreadable recovery key` to replace a kept key the vault cannot open.

`create --to` and `export --to` write a new password-protected file outside the
vault data directory, in an existing parent directory. Neither overwrites a
file. Enter a strong passphrase twice at the hidden prompt: at least 12 Unicode
scalar values and at most 1,024 UTF-8 bytes. `--to` needs a terminal on stdin,
not stdout, and prints no recovery words. `create --to` writes the file before
confirming the new key; `export --to` does not change the kept key. Online or
offline, add `--json` to either file command to print exactly one line:
`{"recovery_key_id":"<32 hex>","path":"<absolute path>"}`. `--json` requires
`--to`, and `--format` cannot be used with `--to`.

`import` and `recover` need a terminal on stdin by default. Never put words or
passwords on a command line or in an environment
variable. When setup runs without a terminal, the Alfonso desktop app pipes the words to
`import --words-stdin`, or the password to `import --recovery-file <file> --password-stdin`.
For a passkey file it uses `--recovery-file` and `--passkey-secret-stdin` with `import` or
`recover`. `create` shows words only on a terminal and never reads a password
from a pipe.

Make a passkey file in the Alfonso desktop app on a computer where the daemon marks
the app as a trusted local caller. To make one without the desktop app, including on
Linux, use a paired iPhone running Alfonso with phone approvals enabled. The vault
must be running, must keep a confirmed recovery key, and must not be in the middle of
replacing it or have its secret home on another vault. Run:

```sh
ck auth recovery-key passkey-file --phone --data-dir "$DATA_DIR"
```

When the terminal says `Approve on your phone: Make a recovery passkey file for this computer`,
open the card on the paired phone, approve the prompts, and save the file on the phone.
On success the terminal shows `Your phone made the passkey file (recovery key <id>). Check that it is saved in Files on your phone.`
The vault cannot confirm the save, and it does not write a copy on the computer.
Ctrl-C stops the wait (exit 130) but leaves the card on the phone. If the terminal
loses the vault after the request may have arrived, check your phone before asking again.

If the card is declined or expires, the command exits 40 and offers the password-file
fallback. Use the same fallback if phone approval is unavailable: run
`ck auth recovery-key export --data-dir "$DATA_DIR" --to "$RECOVERY_FILE"`. With an
explicit `--data-dir`, add `--subc <connection-file>` while the vault runs.

### Import a recovery key from another computer

**Live import on macOS.** Leave the destination vault running and open **Sign-ins & keys**
in the Alfonso desktop app. The app offers import when the other computers agree on a
recovery key id that differs from this vault's readable key id. A vault with no key or
an unreadable key can also import. Enter the 24 words, choose a password-protected export
and enter its password, or choose a passkey file and use its recovery passkey. The passkey
file can have been made on the desktop or on a paired phone. The vault checks that the
supplied key matches the other computers' id before asking you to approve the system prompt.
The prompt reads `Use the recovery key from your other computers`, or, if a key
is already kept, `Replace the recovery key with the one from your other computers`
or `Replace the unreadable recovery key with the one from your other computers`.
If the key is already kept and no change is pending, the vault returns status without
prompting or writing again.

If the reply is lost or the app reports an unfinished change, keep your recovery material
and check status. A matching `recovery_key_id` with `recovery_change_pending: false`
means the import was kept. If a change is pending, let the vault heal it on restart. If
it remains pending, you can discard the unfinished change from the app before trying
again. See [the import wire contract](wire-contract-v1.md#19e-desktop-recovery-key-import-recoverykey_import)
for the resend rules.

**Import from a connected computer.** Leave the destination vault running and run
`ck auth recovery-key import --from-other-computer`. Verify it's you when asked here.
Once the request is filed, open Alfonso on the giving computer or answer on a phone
paired with it. When you allow the card in Alfonso on that computer, its vault asks
"Verify it's you" there. The command names the giving computer as the place to
answer if only its desktop can answer.
It doesn't wait for that answer; check `ck auth status` for the outcome. Leaving the
command does not cancel the request. If your computers keep different keys, use
`--expect-id <32 hex>` to select one; the IDs do not tell you which key is newer.
An existing different or unreadable key requires `--replace`. The names shown for
offers in `ck auth status` are the names used on this computer; the question and
receipt use the names from the giving computer.

For example, after you run `ck auth recovery-key import --from-other-computer`
and answer the question here, the terminal may say “Waiting for approval:
Studio (aaaaaaaa) to Home (cccccccc). Answer on Studio (aaaaaaaa) or on a phone
connected to it by 30 December, 14:05 UTC+01:00.” The time is shown in this
computer's time zone. After answering, run `ck auth status` to see whether the
key was stored.

If nobody can allow the request (`recovery_no_approver`), open Alfonso on the
giving computer and sign in if it asks, or use a phone paired with that computer.
Alfonso may need an update. If an older app answers while the card is open, the
vault may report `transfer_approval_invalid`. It has not given away the key and
the person has not declined. Update Alfonso or use a paired phone, then start
again.

During setup, ask whether to import from another computer. Only if the person chooses
that option, call this command once with `--json`.
Do not pass recovery material, repeat the request, or replace a key automatically.
`waiting` means filed, `approved` or `committing` means not yet kept, and `stored` means
the import completed. `already_kept` means no import was needed. An unconfirmed result
means check status rather than assume the vault did nothing. A request can still be
allowed later on a device the giving computer trusts. On any refusal, offer import
from words or a file instead.

`ck auth status --json` has `recovery_transfer_supported: true` if the running vault
can import from another computer. If the member is absent, don't offer that option.
It includes `recovery_transfer` when there is an outcome or
progress to report. A `stored` outcome is historical and does not say which key
is kept now. A restarted vault can report an uncommitted attempt as `interrupted`,
or an uncertain commit as `unfinished`. Check the current key and
`recovery_change_pending` before trying again. `cancelled` says what happened on
this computer, not whether the other computer saw the cancellation. If the vault
does not answer the status query, only a recorded final outcome appears; absence
of progress does not mean an import is safe to repeat.

After Approvals reconnects, a still-running giving vault can read the same card by ID,
even if the answer no longer appears in the feed. A restarted giving vault does not
resume the request. If the receiver already kept the key, a lost acknowledgement does
not undo the import. The giver may still show the request as approved, so use the
receiver's status to check what it kept.

**Before enabling connected import.** Two isolated vault loops exercised against test
stand-ins do not establish that production Connected Devices and Approvals work together.
Before enabling it, the release owner must verify replay of the checked-in
[Connected Devices roster](../crates/credentials-module/tests/fixtures/callosum/paired-devices-v11/)
and [Approvals exchanges](../crates/credentials-module/tests/fixtures/cingulate/),
including the card read after reconnect, and confirm that a directly paired production
phone presents its own verified, attested approval key. Enable the feature only with
the release owner's clearance after a trial with two real computers and a separate
backup and restore trial.

**Offline import in a terminal or during setup.** For a terminal import, start the
provisioned destination vault to read `fleet_recovery_key_id` from `ck auth status --json`.
If the fleet id is `null` and `fleet_recovery_key_known` is `false`, absence of a
key is not established; get the 32-hex id from `ck auth status` on the first vault
instead. If `fleet_recovery_key_conflict` is `true`, confirm which recovery key you
intend to use before importing. If `fleet_recovery_key_known` is `true`, the fleet
id is `null`, and there is no conflict, none of the paired peers keeps a key.
During setup, recheck status immediately before offering to make a key, since the
known value can go back to `false`. To import, stop the destination vault's module,
then run:

```sh
ck auth recovery-key import --data-dir "$DATA_DIR" --expect-id "$RECOVERY_KEY_ID"
```

Enter the words, or add `--recovery-file "$RECOVERY_FILE"` and enter its password.
For a passkey file, use the Alfonso desktop app (live import above, or offline setup
using the passkey pipe described earlier).
`--expect-id` is required: if the input's id does not match, import refuses without
installing it. Use `--replace` only if you intend to change a recovery key already kept by
the destination vault. Successful import prints `imported <32 hex>`, or `unchanged <32 hex>`
if the key is already kept and you specified `--replace`. When the app runs an offline
`import` or `recover`, it stops the module first and starts it again afterwards.

### Restore the vault

Managed restore into a running vault is not enabled. It is separate from the
folder recovery below: after confirmation it can add missing credentials from
a backup, including one made on this computer, without overwriting or reviving
anything already in the vault. A password for a local program, such as `sudo`,
comes back only from a backup made on the computer it belongs to.

The managed restore integration takes the 24 words over a private pipe to
`ck-claustrum restore-key --stdin`, with `SUBC_CONNECTION_FILE` pointing to the
running service; it never installs them as this computer's recovery key.
If the reply says `recovery_other_key`, keep those words and find the key for
these backups rather than replacing the key you entered.

**Never run a restored copy alongside the live home vault.** The matching master key makes
the backup a complete credential copy, including rotating refresh tokens and federation
settings; concurrent refreshes can revoke the login on both copies.

Put the backup's parts into the vault's folder, `~/.local/share/cortexkit/claustrum/`
(`%LOCALAPPDATA%\cortexkit\claustrum\` on Windows). Backup and Restore writes them as
`claustrum_store/` and `claustrum_recovery/`:

1. Stop the vault: `ck module stop claustrum`.
2. Delete `store.db-wal` and `store.db-shm` in the vault's folder. They belong to the store
   that is there now. If they stay, SQLite puts its changes into the restored one.
3. Put `store.db` in place, and the files of `claustrum_recovery/` into `recovery/`.
4. On Linux and macOS, close both folders and their files to others:
   `chmod -R go-rwx <vault folder>`. That gives the folders mode `0700`.
5. Recover the key if needed, as described below, then start the vault:
   `ck module start claustrum`.

The backup includes neither `key-source` nor `vault-key-name`. An **unscoped** vault can
open the restored store directly if this computer still has the matching master key in a
system key store or in its operator key file. For an unscoped vault only, name a key file
with `--key-path` once if `key-source` is gone. Opening directly leaves no record of the
restore, so a device that was paired and removed after the backup, then paired again,
can answer a secret request still waiting in the backup as if it were new.

A [scoped vault](#keep-both-on-a-copied-computer) restored without `key-source` must be
recovered with `ck auth recover` and its recovery key, even if the matching master key is
still on this computer. The matching `vault-key-name` preserves the scope; recovery writes
a new `key-source` with that scope. Once setup has made a key, a backup under another
master key can't be recovered in place. Recover it into another empty folder instead;
the CortexKit service won't switch the vault to that folder on its own.

Use one of these recovery paths when the key must be recovered:

1. **With the 24 words:** run `ck auth recover` and enter them at the hidden prompt.
2. **With a password-protected export:** run
   `ck auth recover --recovery-file "$RECOVERY_FILE"` and enter the export password at the
   hidden prompt.
3. **With a passkey file:** use the Alfonso desktop app to recover the restored vault
   with the file and your recovery passkey.

Without `--data-dir`, `recover` uses the vault's usual folder. If that vault opens with the
key it has, it may print `already_recovered`. It still repairs a scoped `key-source` if
needed. For a vault that you restored to another folder, add `--data-dir <folder>`.
A vault that serves must be stopped
(`ck module stop claustrum`). One that is closed because its key or password is missing stays
running, and opens by itself once `recover` has finished.

For a program recovering this computer's existing vault, run exactly
`ck-auth recover --words-stdin`, with `--password-stdin` as its only other flag. A vault
that is open must be stopped; one closed for its key or password needn't be. Send the 24 words
through a private stdin pipe and close it. The input is capped at 4,096 UTF-8 bytes,
including an optional final LF or CRLF. Don't put the words in arguments or a file.
The command refuses terminal stdin, never prompts, and checks the vault before
reading the pipe. Exit 13 (`recovery_input_invalid`) means malformed or wrong words.
On exit 0 recheck the vault; on any other failure stop, rather than retrying the words.
If recovery requires an explicit key path, use interactive recovery instead.

On a Linux computer where only a password can keep the key, for example after a forgotten
one, add `--password-stdin` and send the new password on a second line, also of at most 4,096
bytes. It is checked before anything changes: exit 51 means fewer than 12 characters. If the
computer can keep the key itself, the password isn't used; `ck auth key status --json` says
in `key_source` where the key is now.

`recover` chooses a place for the key on this computer and records the source in
`key-source`. A scoped vault keeps its scope and uses only its scoped slot names. It
refuses any operator override before touching the file: remove `--key-path` or
`CK_MASTER_KEY_PATH`. On a Linux server where only a password is left, `recover` asks
for a new password, so run it in a terminal. For unscoped file custody, add
`--key-path <file>` outside the vault data directory. **Never share a `--key-path` between
data directories.** Each vault's writer lease protects only its own directory, not a
key file shared with another vault.

**`--from-backup` can't finish yet.** It needs a stopped vault, and Backup and Restore needs a
running one to hand out the backup. After losing every computer, the vault can't be brought
back from the cloud with this version. A vault folder that you have, from a disk backup or
another computer, opens with `ck auth recover --data-dir <folder>`.

**When a vault is already in the place.** A scoped vault never moves aside: `--set-aside`
exits 54, and `--from-backup` into the scoped folder is refused even if the folder is empty
or missing. Recover a store you've already restored there in place if its key slots allow
it, or recover into another empty folder.

For an unscoped vault, `ck auth recover --from-backup` looks at the folder and at the key
store before it downloads anything:

- An empty vault, which never held a credential, a secret, a grant or anything else of
  yours, moves aside by itself. One line says where it is now.
- A vault that holds something stays, and the command names two ways as commands to paste:
  recover into a new folder, or add `--set-aside`. In a terminal it also asks whether to
  move the vault; the default is no.
- The key of a vault whose folder you moved away yourself is still in the key store under
  the old folder's name. The command refuses with `key_store_occupied` and names the same
  two ways. With `--set-aside` it keeps that key for a new folder; put the files of the
  vault you moved into it, and it opens there.

A vault set aside goes with its key to `<vault folder>.aside-<date>` beside the old place.
Nothing is lost: open it with `ck auth list --data-dir <that folder>`. A vault with a password
doesn't open there. Its sealed key goes to the folder of the same name with `-key` at the end,
and opens only when both folders have their old names back. The vault must be
stopped (`ck module stop claustrum`); a running one is never moved. `--set-aside` also works
without `--from-backup`, when a folder you restored stands where another vault was.

`recover` refuses to overwrite a different key in either the Current or Next slot. A
key left in Next by an aborted master-key rotation blocks recovery even when Current
holds the right key. If the vault still opens with its matching key, keep the module
stopped and complete a `ck auth rotate-master-key` on that vault to clear Next, then
take a fresh backup. Don't delete either slot to force recovery. If the destination
holds another vault's key, recover into another empty folder. For an unscoped vault,
moving it aside as described above is also an option.
Success prints `recovered <master key id>` or `already_recovered <master key id>`;
these ids name the master key, not the recovery key.

After `recover` on a vault that uses signed secret permissions, no device can answer a secret
request until Connected Devices confirms its approval key, and a device this vault sees for the
first time can answer only requests made after the recovery.

`recover` also forgets this vault's member id. The vault learns it again from Connected
Devices, without `ck auth federation self`. If you restored the folder and its key without
running `recover`, set the id yourself with `ck auth federation self <member>`.

**Restore a vault only on the computer that it comes from,** or together with everything else
of that computer. It holds the computer's identity, and Connected Devices doesn't start on
another one with it. See
[The vault of another computer](vault-sync-runbook.md#the-vault-of-another-computer).

**A restored vault brings back access that you took away after the backup.** That holds for
grants, for plugins (enrollments) and for access handles, also after `recover`: nothing in the
backup shows that they were revoked, and the vault can't notice that its store is an older one.
A program that still has its old token or handle can then use your keys again. So check after
every restore:

```sh
ck auth grants          # end one with: ck auth revoke-grant
ck auth enroll list     # end one with: ck auth enroll revoke --name <name>
```

`recover` counts them at its end and names the keys that have access handles. If it can't read
them, it says so; check them yourself then. If you opened the store without `recover`, end the handles of each key whose handles you don't know:
`ck auth revoke-all-handles --id <id>`. A program that still needs one gets a new one with
`ck auth mint-handle`.

### Put back a Connected Devices identity

If the system can't show the question itself, list the current version with
`ck auth module-secret list --module callosum`, then run `ck auth module-secret
set-aside --module callosum --name identity --expected-version <n>` in a terminal
with the vault running. Confirm the question to archive the current identity;
every pairing on this computer ends.

Stop Connected Devices before you begin. Its `before-<date>` folder and the vault
item were set aside together: put the matching folder back with the item, not an
older folder or a folder from another computer.

1. List the protected identities with `ck auth module-secret list --module callosum`.
2. Run `ck auth module-secret put-back --module callosum --name identity.before-<n>`
   using the matching name. If the vault already holds a current identity, the
   command moves it to the next free `identity.before-<n>` in the same transaction
   and prints that name. It does not delete or print either identity.
3. Put back the matching `before-<date>` folder, then restart Connected Devices.

The running vault uses the usual approval for a change that widens access. The
offline command takes the vault write lease; if approval is required, use the
running vault instead. A quarantined identity stays unreadable after put-back.

### Backup timing and recovery-key replacement

**Take a fresh backup after completing a master-key rotation, recovery-key replacement
or recovery-key import.** Engram can capture `store.db` and `recovery/` at different
times. A backup with the database from after a rotation and `recovery/` from before it
can lack the wrap for the database's master key; the words cannot open that backup on
their own. Rotation does not change the words.

When a backup straddles a create, replace or import, `recover` accepts whichever words
open the wrap for the database's master key and adopts them as the vault's kept recovery
key if they differ from the database's confirmed key. Those words then protect future
copies too. In contrast, if you restore in place and open with the existing master key
without running `recover`, the vault can rewrite the wrap from the restored database's
confirmed key. The same happens if you restore the store from before an update.
From v0.7.0 on, `ck auth status` and the health details say
"The recovery key with the ID … counts again, because an earlier state of the vault was put
back", with `earlier_recovery_key_counts: true` in `ck auth status --json`, until you make a new
key. The note is the file `recovery/earlier-key-counts`, and the log has one warning. If you
don't have the words of the named id, run `ck auth recovery-key create --replace`, save the new
words and take a fresh backup.

`create --replace` changes the words, not the master key. After `Saved`, the old words
and old exports no longer open the live folder or a complete copy of it taken after the
change. They still open a copy that you made yourself before it. They also open the cloud
backup's one recovery copy until Backup and Restore encrypts it again with a key derived from
the new words. From then on the new words open every backup of the account, older ones too,
and the old words open none. Backup and Restore looks for a new key at its start and once a
day, so keep the old words for one more day if you use the cloud backup. A mixed restore with
`store.db` from after the replacement and `recovery/` from before it can bring the old
words back: `recover` adopts them if they open that wrap.
`recover` reports the adopted id and warns if the restored store records that those words
were replaced earlier. If they may be exposed, replace them again before taking the next
backup.

If you use a passkey file, make a new one through the Alfonso desktop app after
`create --replace` completes. A file is stale if the recovery key id the app reads
from its header differs from the full 32-hex id shown by `ck auth status`. The file
name is only a hint. A stale file still opens backups taken before the replacement,
but not a complete backup taken after it.

### Verify the restored vault

If the store can't open with the key this machine has, an open error need not mean the
database is damaged. Compare the master key id the database wants with what this machine
can resolve:

```sh
sqlite3 "file:$DATA_DIR/store.db?mode=ro" \
  "SELECT key_id FROM vault_secrets WHERE name = '__vault_audit_key__';"
ck_key_verify --data-dir "$DATA_DIR"     # feature-gated tool, takes no lease
```

`KeyMismatch` names both fingerprints: the store is fine and the key is wrong.
`NoSlotMatchesDb` means no slot in the recorded backend matches: a native-store item may be
absent or scoped to a different canonical data directory, or the operator file holds the
wrong key.

Once the matching master key is available to the restored vault, start the module and
verify:

```sh
ck auth verify-audit       # intact
ck auth status             # every credential serving (N/N), or the expected degraded set
ck auth usable             # stranded: 0
```

A whole-store restore brings back the snapshot's state wholesale: every capability handle
that was live then (including ones revoked since, because revocation lives in the same
table), its open refresh intents, older key versions, and the replacement hold ledger and
old-sign-in fence as they were then. An older copy from before a hold has no hold on the same
computer until the Connected Devices watch answers. This is not the portable recovery flow
for a [replaced computer](#this-computer-was-replaced). Revoke the handles that should stay
dead rather than deleting rows, and re-check keys other machines remember
([section 11](#keys-other-machines-see-rotate-with---replace)).

On the same computer, also run `ck auth secret program list` and remove any program places
that should stay removed. The restore brings back the places and their confirmations from the
backup, including ones removed since. Another computer can't use or list those places. Each
time the vault opens the store, it ends every open program run request and unused approval,
including after a restore or when a closed vault opens without restarting. No old yes can
release a key; every run still asks.

A whole-database snapshot also contains any `recovery.transfer_withdrawals` and
`recovery.transfer_progress` settings. They contain only public bookkeeping, never key
material or permission to resume a transfer. Recovery that resets fleet records clears both.
An ordinary reopen can use pending withdrawals only to clean up old approval cards; receiver
progress is status information, not a way to restart a request or acknowledge an import.

After `ck auth recover`, the permissions of your Fonsos, bots and automations come back by
themselves. They stay on hold until Connected Devices has delivered them and every revocation
again, usually within a few minutes of both programs running. Until then, a program that
needs one is told to try again shortly. A bot permission you revoked on this computer
shortly before the backup can come back if its revocation had not been sent yet, so check the
list and revoke it again if you see it. Permissions that had ended stay ended.

If the backup was made while a Fonso with a GitHub App was moving to or from this computer, the
restored vault has that move open again. At its start it asks Agents and Projects where the
Fonso lives now, and then puts the App to use here or drops the unfinished copy. If the answer
isn't certain, it changes nothing, writes a warning with the move's id to its log, and asks
again, at the latest at its next start.

**Other backup tools reach this data too.** On macOS, Time Machine includes
`~/.local/share/cortexkit/claustrum` unless excluded, and a Time Machine restore of the data
directory is the same whole-store restore. Handle files and enrollment tokens that consumers
write under `~/.config` or `~/.local/state` are also copied into every snapshot whatever their
mode, and those copies outlive a revoke (the live vault still refuses them, until a store
restore brings the old handle back). Check with `tmutil isexcluded <dir>`: the question is not
whether one backup entry covers a path, but whether any backup tool reaches it.

### Recovery exit statuses

Classified recovery refusals print `refused: <code>` to stderr. General exit
statuses still apply, including 3 for a held writer lease without an online
path and 4 for a rejected `--key-path`. If the vault's folder can't be written to, for example
on a full disk, a command says so with the system's reason and exits 1. An online Verify it's you step that is
declined exits 7; an unavailable check exits 8 and gives the reason and the
stopped-vault fallback.

| Exit status | Refusal code | Meaning |
|------------:|--------------|---------|
| 1 | — | Unusable vault reply: `the vault's reply could not be used; no new recovery key was kept` (create) or `the vault's reply could not be used; no file was written` (export). |
| 10 | `needs_terminal` | Words-only `create` needs a terminal on stdout. `create --to` and `export --to` need a terminal on stdin, not stdout, as do `import` and `recover` when you enter words or a password. |
| 11 | `recovery_key_exists` | The vault already keeps a recovery key; no replacement was requested. |
| 12 | `no_recovery_key` | The vault has no confirmed recovery key to export. |
| 13 | `recovery_input_invalid` | The words are invalid or don't open the wrap, the passkey input is invalid, or the recovery file didn't open with the password or passkey. At a terminal a second line says which: words with a wrong word or order, words of another recovery key (with the id of the one that the vault needs), or a wrong file password. It never names a word. With input from a pipe there is only the code. |
| 14 | `recovery_file_invalid` | The recovery file is missing, unreadable or has an invalid format. |
| 15 | `recovery_key_mismatch` | The imported key id does not match `--expect-id`. |
| 16 | `recovery_wrap_missing` | The wrap for this database's master key is missing or has the wrong length or format tag. The vault in this folder can't be recovered; to get one from Engram, use `--from-backup`. |
| 17 | `recovery_wrap_stale` | The opened wrap does not match the database's master key id. |
| 18 | `recovery_store_unreadable` | The vault database is missing or unusable, or its sealed audit key could not be opened. |
| 19 | `recovery_key_unreadable` | The kept recovery key cannot be opened, or recovery maintenance blocks master-key rotation. Run the repair command printed with the refusal: `ck auth recovery-key create --replace`, or `--replace --discard-pending` for an unfinished change, with the module stopped. |
| 20 | `key_store_occupied` | Current or Next holds a different master key. For a scoped vault, recover into another empty folder. |
| 21 | `key_store_unavailable` | The key can't be stored on this computer now. The message says what helps on this system. |
| 22 | `export_destination_exists` | The export destination already exists. |
| 23 | `export_destination_in_vault` | The export destination resolves inside the vault data directory. |
| 24 | `export_destination_invalid` | The export destination's parent directory could not be resolved. |
| 25 | `password_rejected` | The passwords don't match, or the password has fewer than 12 Unicode scalar values or more than 1,024 UTF-8 bytes. |
| 26 | `recovery_change_unfinished` | An unresolved recovery key change remains; follow the `--discard-pending` repair above. |
| 27 | `export_write_failed` | The export could not be written durably; an export audit row may already exist. |
| 28 | `recovery_wrap_unreadable` | The wrap could not be read; check access to `recovery/` and retry. |
| 29 | `passkey_secret_required` | A passkey file was supplied without `--passkey-secret-stdin`. Use the Alfonso desktop app to open the file. |
| 30 | `passkey_secret_unexpected` | `--passkey-secret-stdin` was supplied with a password-protected export. Omit the flag and use the hidden password prompt. |
| 32 | `backup_vault_exists` | The destination of `--from-backup` is scoped, holds an existing vault, or cannot be used as a restore destination. See [Restore the vault](#restore-the-vault). |
| 33 | `backup_engram_unavailable` | The CortexKit daemon cannot be reached, Backup and Restore is not running, or a catalog check or backup query did not yield a usable reply. |
| 34 | `backup_account_file_invalid` | The account token file is invalid or Backup and Restore rejected the token. Use `ck account human-token --output <file>` to mint a fresh 15-minute token. |
| 35 | `backup_declined` | Verify it's you was declined or did not complete. The detail line reads `Not recovered. You declined Verify it's you.` or `Not recovered. Verifying it's you didn't complete.` When this computer can't ask, the line says why and what to do, for example to run `ck setup operator-prompt`. |
| 36 | `backup_outcome_unknown` | Backup and Restore did not return a usable reply after a rekey or real restore request was sent. It is safe to rerun the same command. |
| 37 | `backup_computer_ambiguous` | More than one computer has a recoverable vault. Choose one of the listed computer IDs with `--computer`. |
| 38 | `backup_vault_not_found` | No eligible computer has a restorable backup containing both the vault store and recovery entries. |
| 39 | `backup_restore_failed` | Backup and Restore refused the request, found the vault in the newest backup damaged, or the backup preview, restore, assembly or publication failed. Check stderr for details. |
| 42 | `recovery_busy` | Another password operation is using the vault's password derivation slot. Try again later. |
| 43 | `request_unknown` | The vault no longer has the create request. If confirm was sent, check its outcome before discarding a copy. |
| 44 | `file_limit_reached` | This create request has already made eight files. |
| 45 | `recovery_outcome_unknown` | The outcome could not be established. If a file was written or words were shown, keep them and check status after stopping and restarting the vault. |
| 46 | `discard_pending_needs_stopped_vault` | Stop the vault before using `--replace --discard-pending`. |
| 47 | `vault_too_old` | The running vault does not recognize this recovery operation. Update it or stop it and rerun the command. |
| 48 | `recovery_key_changed` | The kept key changed while preparing, confirming, or exporting. Check the current key before starting again. |
| 54 | — | `--set-aside` is not supported for a scoped vault. No vault or key moved. Recover into another empty folder. |

`recovery-key passkey-file --phone` also exits 40 for a decline or expiry, with
instructions for making a password file instead. This is not a `refused: <code>` line.

---

## 11. Key rotation

### The master key

```sh
ck auth rotate-master-key     # offline: stop the daemon first
```

This is a crash-safe two-slot handover: it stages a new key, re-wraps every record and the
sealed audit key in one transaction, then promotes the new key. A crash at any point reopens
cleanly under whichever key matches the database, including when a previous rotation was
itself interrupted (a staged-but-unpromoted rotation is healed before a new one is staged).
Verify with `ck auth verify-audit` and `ck auth status` after restarting the daemon.

### Signing and KEM keys

```sh
ck auth mint-signing-key --id signing:<name>[:<generation>]   # prints public key hex and key_id
ck auth mint-kem-key --id kem:<name>                           # prints public_key_hex and key_id
```

Both generate the key pair in the CLI process and seal the private half directly into the
vault; it is never written to a file, argv, environment variable or output. Both are
create-only by default; normal rotation of a key that verifiers pin by id is a new
`<generation>` id.

`kem:mac-push:<n>` seals the alerts for paired phones. Such a key is stored together with a
random root, from which each phone's alert secret is derived. The root is never printed.
Agent Coordination makes the next key and removes the old one itself
([wire contract, section 13a](wire-contract-v1.md#13a-keys-and-secrets-for-phone-alerts-push)).

### Keys other machines see: rotate with `--replace`

Some signing keys have their public half announced to other machines, which remember it
together with the key's `record_version` (for example the per-machine message-signing key
`signing:msgsig`). For these, a rotation must keep the credential id and move the version
forward:

```sh
ck auth mint-signing-key --id signing:msgsig --replace
```

`record_version` only increases within one row's life. `ck auth remove` deletes the row, and
minting the same id again starts at version 1; a whole-store restore also brings back an older
key at its older version. In both cases peers remember a higher version than this machine
serves, keep the key they hold, and raise an alarm naming the version to beat ("rotate above
N"). Run the `--replace` above until `record_version` (see `ck auth status`) is higher than N.

A key rotated to a new generation id instead (for example a bus account key
`signing:<name>:<generation>`) needs its consumers re-granted on the new id.

### ck-bus keys

Every daemon start ensures five sealed Ed25519 keys exist:
`signing:bus-leaf:1`, `signing:bus-hub-operator:1`,
`signing:bus-hub-account:1`, `signing:bus-hub-tls:1`, and
`signing:bus-federation-account:1`.
Every computer gets all five; unused hub keys need no ceremony. Startup never
replaces an existing key, even a damaged one, and each initial creation has exactly
one `fleet_key_create` audit row. Private keys stay in the vault: ck-bus asks
`credential.sign` to sign NATS nonces, JWT inputs, or TLS CertificateVerify bytes.
See the wire contract's purpose-bound ck-bus section for the exact input grammar.
Malformed purpose inputs return `invalid_params` and produce no signature or write.

During setup, grant `reserved:ckbus` exact `read` and `sign` on each of these ids.
For `signing:bus-federation-account:1`, ck-bus reads the public half to list in the
computer's federation account JWT and signs user JWTs for modules in that account.
The same fence applies to every generation. Other grants and bearer handles are
refused with `bus_key_reserved`; category grants do not cover bus keys. `read`
serves only the public half. Startup leaves per-signature auditing off to avoid a
row for every TLS handshake. Startup also leaves operator-signing opt-in off; an
explicitly opted-in operator signature remains audited and purpose-checked.

Rotate a bus signing key in place with **`ck auth mint-signing-key --id <id> --replace`**,
retaining its credential id and increasing `record_version`. Never delete and re-mint
it: that resets the version. Re-grant consumers if deliberately changing to a new
generation id. Rotating `signing:bus-hub-tls:1` changes the hub's TLS
SubjectPublicKeyInfo (SPKI), the public-key identity that callosum announces;
coordinate the new announcement with the hub rollout. Rotating
`signing:bus-leaf:1` requires a new leaf JWT issued by the hub for the new public key.

After the operator confirms a hub move, ck-bus can replace only
`signing:bus-hub-tls:1` itself with `bus.hub_tls_rotate` and its exact `sign` grant.
The new identity tells reconnecting computers that the hub has emptied its streams,
so they know to send again. No additional confirmation is needed, and repeating
the request for the old public key does not rotate a second time.

### Bus-seal KEM key

Startup also creates `kem:bus-seal:1` if absent. During setup, grant exact `read`
to `reserved:callosum` to announce the public half, and exact `open` to
`reserved:ckbus` for Fonso hand-offs and `reserved:engram` for move archives.
Other grants and bearer-handle minting are refused with `fleet_key_reserved`.
Senders seal locally to the announced X25519 public key, using the recipient
module's required `info` prefix from [the wire contract](wire-contract-v1.md#10-credentialopen).
When using a new generation, repeat the exact grants for the new id.

---

## 12. Deploy and roll back

### Build

For local daemon/`ck auth` iteration, the order is **fast check → build/sign → place →
live acceptance → full gate and CI**. A local fix need not wait for integration CI or landing on master.
Migrations still require the pre-migration snapshot procedure first; the faster build
path does not change the backup or rollback requirements below.

```sh
# While iterating (includes committed, staged, unstaged and untracked changes):
./scripts/fast-check.sh
# Commit the final source before building; --fast reruns the check on that clean commit:
PROBE='<command> should print <X> against the live daemon' ./scripts/release-build.sh --fast
```

`fast-check.sh` compares against `origin/master` (or an explicit `--base <ref>`), checks workspace formatting,
workspace, and lints/tests changed crates. It always runs consumer wire-contract tests,
authorization/uniform-refusal/anti-enumeration tests, the no-secret-output and direct-nonce
source scans, and migration safety tests. It names the exact filters and skipped full-gate
arms in its output. Release signing is still checked by the builder, not by the fast check.

`release-build.sh --fast` permits a clean, committed local revision even before it reaches
`origin/master`. It runs the fast check itself and refuses if checks change the source or
HEAD. It skips `real_daemon_e2e` and `cli_admin` tests against the staged binaries, so live acceptance is mandatory, not an
optional substitute for a source test. `build-info.txt` records `fast_path`,
`on_origin_master`, the observed `origin_master` SHA, and whether the fetch succeeded. An
unresolved remote is recorded as `unknown`, not as an ancestry pass. Without `--fast`, the
existing branch/ancestry guards and staged-artifact suites remain. Published
releases still use the guarded release workflow; the fast lane is not a public release path.

Default and fast builds refuse on a dirty tree, stamp the source revision into both binaries, sign each with its
pinned identifier and the hardened runtime, and prints the revision and sha256 it produced. It
builds with `CARGO_TARGET_DIR=target/stamped` and copies the artifacts to
`target/staged/<rev>/`, where a later cargo build cannot overwrite them. A stage is safe from
overwrite but not from `cargo clean`, which removes everything under `target/`; do not run it
between staging and placement.

**Every build carries a reachability probe**: `release-build.sh` refuses without `PROBE`. The
probe names the behaviour that proves the change is LIVE rather than merely placed; only the
requester knows it. `none: <reason>` is a valid answer for a build with no observable change.

Signing uses pinned identifiers:

```sh
codesign --force --sign - --options runtime --identifier ck-claustrum target/staged/<rev>/ck-claustrum
codesign --force --sign - --options runtime --identifier ck-auth target/staged/<rev>/ck-auth
```

macOS's default ad-hoc identifier embeds the binary's link-time UUID, so it changes on every
build, and macOS binds privacy grants to that identifier; an unpinned release silently revokes
them. Pinning also makes the published hash equal the placed hash. **Do not re-sign at the
destination**: one `codesign --force --sign -` there reverts the identifier.

### Place

Place by **rename**, never by a plain `cp` over the destination:

```sh
cp target/staged/<rev>/ck-claustrum ~/.local/share/cortexkit/bin/.ck-claustrum.incoming
mv -f ~/.local/share/cortexkit/bin/.ck-claustrum.incoming ~/.local/share/cortexkit/bin/ck-claustrum
```

`cp` rewrites the destination in place, keeping its inode. Overwriting pages under a mapped,
code-signed image invalidates the signature: the placed binary is killed with SIGKILL
(`rc=137`, no output) the next time it executes, while the running daemon keeps serving from
its old mapping, so a restart in that window takes the vault down. Rename allocates a new inode
and leaves the running process's mapping intact. It also keeps the inode acceptance leg
meaningful: after a `cp`, "running inode equals disk inode" passes for the wrong reason.

### Accept

Restart the module, then run the acceptance ladder:

```sh
scripts/accept-deploy.sh <rev> target/staged/<rev>
```

Run the script rather than retyping its legs. Each leg is able to fail:

| check | why it discriminates |
|-------|----------------------|
| installed hash equals its staged artifact's hash | compares each installed binary with an independently staged build, not with itself |
| `<dest> --version` reports the revision you built | the only check that asks the binary what it is |
| the running process's image inode equals the deploy path's inode | proves the process is not still executing an unlinked predecessor |
| the open `store.db` is the one you expect | every other check answers "is it healthy", not "is it the right vault" |
| `ck auth status` exits 0 and reports `vault: ok` (retired credentials allowed) | requires healthy vault state, not every credential serving; reauth, corrupt and fenced-out states are refused |
| mint a throwaway handle, then revoke it | exercises the fenced write path and its atomic audit append |

The digest leg runs only when the optional staged directory is supplied. It proves
staged-versus-installed identity, not a change from the previous installation; a
no-op deployment of the same bytes is allowed. If the deployment must replace old
bytes, capture each installed binary's digest before placement, then compare it
with the staged digest separately and retain both values with the deployment record.

The store check asks the kernel rather than the process:

```sh
lsof -p "$(pgrep -a -x ck-claustrum)" | awk '$NF ~ /store\.db$/ {print $NF}'
```

Use `pgrep -x`, never `pgrep -f`: `-f` matches the whole command line, including any shell
whose script text contains the name. And by default `pgrep` excludes its own ancestors, so from
a shell running under the supervisor `pgrep -x ck-subc` returns nothing while the supervisor is
alive. `pgrep -a` includes ancestors; `ps -axo pid=,comm= | awk '$2 ~ /ck-subc$/'` needs no
flag. An empty `pgrep` is not evidence a process is down. Do not use `pgrep -v` as an inverse:
an excluded ancestor lands on the non-matching side.

**What the ladder does not cover: whether the behaviour you shipped is reachable.** Every leg
asks whether the right bytes are in the right place. A CLI change whose logic runs inside the
daemon is not live until the daemon half is placed and restarted. Exercise the build's probe end
to end, and if it does not show, check which binary owns the behaviour before assuming the
deploy failed.

After `accept-deploy.sh` and the live probe pass, run the full checks and fix forward on any failure:

Choose a `<train-name>` for the deployment (for example, `deploy-v1.2.3`); reuse
the same name when fixing and retrying that deployment's train.

```sh
./scripts/gate.sh
# train-push.sh pushes a train branch, waits for its Linux, Windows and macOS CI,
# and moves master only when that CI is green.
./scripts/train-push.sh <train-name>
```

`scripts/gate.sh` is post-deploy feedback for local iteration, not permission to omit CI.

If a hash comparison fails after someone re-signed the binary, re-sign a **copy** of the known
build with the known identifier and compare that; `dwarfdump --uuid` (invariant under signing)
and a signature-stripped `shasum` also settle it. `LC_UUID` identifies a (commit, path,
toolchain) triple, not a commit: the same commit built in two checkouts gives two UUIDs. To
name the commit a running binary came from, ask `--version`.

### When to cut a build

At the behavioural boundary, not on a timer. CLI-only commits accumulate freely. The moment a
commit touches daemon-linked source (anything the crate `claustrum-daemon` is built from,
so every crate's `src` except `claustrum-cli/src` and `claustrum-client/src`), that is the cut point and the pair ships together.

### KEM open probe

After deploying a vault that serves `credential.open`, mint a disposable recipient with
`ck auth mint-kem-key --id kem:probe` (save the printed `public_key_hex` and `key_id`). Grant
`open` on the exact `kem:probe` selector to a test module with `ck auth grant --principal
reserved:<module-id> --selector-kind exact --selector kem:probe --operation open`. Seal a
message with `cargo run -p credentials-module --example kem_seal_probe -- <public_key_hex>
<plaintext> > /tmp/kem-fields.json`, then run `cargo run -p credentials-module --example
vault_read_probe -- --subc <connection-file> --as-module <module-id> --scoped-id kem:probe
--open-fields /tmp/kem-fields.json`. The probe opens twice on the same bound connection: verify
identical `plaintext_b64` values and a `key_id` matching the minted value. Check for exactly one
`scoped_first_use` event for `(kem:probe, <module-id>, open)`, then revoke the grant with
`ck auth revoke-grant` using the same selector and operation, and remove the key with
`ck auth remove --id kem:probe`. The disposable probe does not exercise a real consumer's
principal, so a real consumer's first open still needs its own verification.

### Roll back

Keep the two most recent rollback copies of each binary
(`~/.local/share/cortexkit/bin/ck-auth.pre-<rev>-<ts>`) and delete the rest; every one is
reproducible by re-running `release-build.sh` at its rev. A bin directory full of
similarly-named binaries is where somebody eventually runs the wrong one. Delete on sight any
copy named for an event rather than a rev. `release-build.sh` prunes staged trees itself,
keeping the three newest and, whatever its age, the stage matching the deployed binary.

Schema step 60 rebuilds `read_grants` to add the exact-only `installation_token`
operation without changing existing grants. Snapshot the store before restarting on
each computer; a step-59 binary cannot open a step-60 store.

**A daemon rollback copy stops being a rollback target at the next migration.** Rolling the
daemon back requires the target's migration chain to be at least as new as the store's.
A binary refuses to open a store ahead of its chain, naming both versions, but that refusal
lives in the binary you roll back TO: a target that predates the refusal migrates and serves a
schema it cannot reason about, and fails at the first write of the wrong shape. Check the
target against the store:

```sh
sqlite3 "file:$DATA_DIR/store.db?mode=ro" \
  "SELECT MAX(version) FROM cortexkit_schema_version WHERE namespace='credentials';"
git merge-base --is-ancestor <newest-migration-commit> <target-rev> \
  && echo "target carries that migration" || echo "STALE: not a rollback target"
```

A stale target is not a rollback. Restore the store alongside the binary from a backup taken
before the migration (with its master key, [section 10](#10-backups-and-restore)), or roll
forward.

**Do not roll the vault back after it has created a card with `grant.hour`.** A vault from
before this feature is unsupported on that data, even when its schema version matches and
all the cards have closed: an accepted hour can outlive its card. If the clock is set back,
old software can serve an accepted or recovered hour up to ten minutes before its signed
start. It can accept a permanent answer the current vault would refuse because of its answer
time or statement, lose an unsettled hour or a late answer, and send unsent or lost cards
without checking for hour support. It may also return the ID and later answer deadline of
an answer-only or settled card and keep counting it at the open-card limits until then. No
migration gate or downgrade support was added for this feature.

To roll back a binary: place the rollback copy by rename exactly as above, restart the module,
and run `scripts/accept-deploy.sh` against the rev you rolled back to.

### Federation setup and recovery

Automatic login sharing and GitHub permissions manifest version reports need the
shared NATS hub and a ck-bus hub grant for `claustrum`. The vault obtains that grant
using its identity on the supervisor's registration channel. Callosum still supplies
pairing and peer keys and carries on-demand reads; it does not carry these two lists.

The vault starts and serves local requests even when it cannot reach the hub. A
configured hub that the vault cannot reach for 60 seconds causes `bus_unreachable`.
If no hub is configured, `metrics.hub` is `not_set_up`; that is normal on a single
computer and does not degrade vault health. The federation log tells you why
sharing has not started:

| Log | What to do |
| --- | --- |
| `hub unavailable; retrying in the background` | If no hub is configured, no action is needed. Otherwise check that ck-bus and the shared hub are reachable. The vault retries without a restart and resumes publishing and reading the lists when connected. |
| `hub sharing disabled: missing ck-bus hub grant for claustrum` | Make sure ck-bus supports the `claustrum` hub user and grant it hub access. Restart the vault after granting access; the refusal is not retried. |
| `hub sharing needs the registration channel; disabled on the legacy launch path` | Upgrade the supervisor and launch the vault with a registration channel. The legacy launch nonce is not used for hub access. |

A hub outage does not itself remove any previously stored login copies. Changes to
shared login lists and remote manifest version reports cannot arrive during the outage.

The first time ck-bus names the connected hub, or when its hub id changes, each
vault queues its login lists and its own signed activation report from local
state. This covers a hub move even if the destination is the first hub the vault
has seen named. No data is copied from the old hub, and matching values already
on the connected hub can be left in place. Seeing the same hub id again, or
connecting through an older ck-bus that does not report a hub id, does not queue
a re-seed.

#### Move a sign-in to another computer

Sharing lets your other computers see a sign-in and request access from the computer that
holds it. Moving changes which computer they ask. Only that computer renews the sign-in
if the provider allows it.
Before that computer goes away for a while, for example for a repair, let another one hold
its sign-ins:

```sh
ck auth move --all --to "Mac Studio"      # or --id <id> for one of them
```

Run it on the computer that holds them now. To move them back, run it on the other one.
Nothing needs signing in again, and programs on both computers go on.

It needs both computers on, connected in Connected Devices, and sharing their sign-ins with
each other. The command says what is missing. If programs read a sign-in with a
[handle](#capability-handles), it lists the handles and stops. `--drop-handles` goes on and
ends them. Grants stay on each computer as they are.

A sign-in that can't be renewed moves, too: a one-year Claude token, Devin, DigitalOcean, and
some MCP servers. The other computer then has the token itself, so it works there while this
one is off. The end date goes along, and the other computer warns before it. A sign-in that
has ended needs a new sign-in before it can move.

If the other computer doesn't answer in the middle, the vault keeps trying, also after a
restart, unless the [replacement hold or fence](#this-computer-was-replaced) blocks the
sign-in. `ck auth status` names the sign-in and says why it waits (`moving` with `--json`).
Without a replacement block, this computer serves the access it still has until it expires,
then answers `credential_moving` until the move is settled.
Wait for the move to finish or cancel it before editing the plan or clearing a sign-in problem.

```sh
ck auth move --cancel --id <id>
```

stops a move that hasn't arrived. Once something was sent, only the other computer knows
whether it has the sign-in, so the command needs its answer. A delivered move can't be
recalled. A replaced vault does not send the sign-in again; cancel or the answer to an
earlier delivery ends the move. If the other computer never comes back and you can sign in
here, run `ck auth login --provider <provider> --id <id> --replace`. That is a new sign-in,
which the other computer can't disturb.

**A backup from before a move** still has the old sign-in. As soon as the restored vault
reads the other computer's list, it turns that sign-in into a copy. If it renews first, the
provider may end the sign-in on both. So before you restore such a backup, stop the vault on
the computer that has the sign-ins now, or be ready to sign in again. This risk isn't there
for a sign-in that can't be renewed: its token from the backup works, and using it on both
computers ends nothing. The restored vault turns it into a copy all the same, and the copy
works only while the other computer is on.

#### Pause syncing saved keys and secrets

Saved keys and secrets sync between your paired computers by default. Sync needs member
mapping and login sharing, and both are on unless you turned one off. Set `secrets_sync` to `false` in the fleet settings to pause it across your
computers, or in this computer's `<config home>/cortexkit/claustrum.jsonc` to pause
it here only. A value in that file overrides the fleet value:

```jsonc
{ "secrets_sync": false }
```

This setting needs the daemon's config gate and takes effect without a restart.
The vault sends `ended` in place of its lists and stops taking item updates from
peers; previously synced items are kept. Login sharing continues unchanged. Turning
sync back on resumes updates and is a change that widens access: the daemon handles
approval at Careful and Locked. Safety presets do not change `secrets_sync`. Use
`ck auth status --json` or health detail to check whether the vault applied the pause.

To keep one already-synced key on a single computer, run
`ck auth this-computer-only --id <id>` on that computer: it keeps the value there
and deletes the key from your other computers (confirm at Careful and Locked). If the
computers have different values for it, each of the others keeps its own instead.
For an agent secret, run `ck auth secret this-computer-only --name <name>`; it
keeps the secret there and deletes it, with its grants and pending requests,
from your other computers. `--off` lets either sync again. Mark a sudo password on the
computer where it was saved; [no other computer can use it](vault-sync-runbook.md#set-up-sync-and-check-it).

#### Keep this computer's vault separate

Edit `<config home>/cortexkit/claustrum.jsonc` to opt this computer out of automatic
login sharing:

```jsonc
{ "login_sharing": false }
```

The config home is `XDG_CONFIG_HOME` (normally `~/.config` on Unix); Windows also
accepts that override and otherwise uses roaming `APPDATA`. If `claustrum.jsonc` is
missing, or has no `login_sharing` field, login sharing stays on (`true`). Comments and
trailing commas are accepted. Unknown fields and values that do not match a setting's
schema (for example a non-boolean `login_sharing`) are invalid.

When the subc daemon offers its config gate, the vault declares the schema and user
file path on each connection. The daemon validates edits against that schema and
delivers configuration before the vault starts federation. With Settings protection off,
the gate serves the file as it is on disk. Turn protection on with `ck config protect on`.
From then on, a file edit is only a proposal. Review and approve it in Alfonso under
**Settings → Settings protection**, or run `ck config plan` and follow its instructions.
The vault applies the file bytes delivered by the
gate, not the daemon's computed effective value. If the gate refuses delivery, the
vault retains its last applied setting rather than reading the file.

Only daemons without the gate get a direct file read and a 2-second poll, and only
for `login_sharing`. Neither sharing path needs a vault restart. `ck auth federation
sharing status` prints the path and local file's resolved value without a daemon or
vault key, not the gate's approved value. Use `ck auth status` for the recorded
[vault safety settings](#vault-safety-settings).

Turning sharing off revokes the permissions that sharing gave other computers
(`sharing_switch`) and removes the login copies this computer received automatically
(`home_watch`). The vault records both changes and the setting in one audited transaction.
The home publishes an authenticated
`ended` value to the hub for affected members, which then remove only automatic copies
of that home's logins. A member that cannot reach the hub keeps its copies until it
receives `ended` or learns of an unpair or re-pair from Callosum. A vault does not apply
received hub lists while its own sharing is off. Operator grants and hand-added remote records
remain, as do local logins; operator-granted token reads and secret use still work.
Turning the setting on triggers a fresh Callosum read. Grants and copies return from
live state, with login lists read from the hub, without manual recreation.

Invalid configuration never turns sharing on: startup applies off, while an invalid
edit keeps the last applied value. A WARN names the path and redacted reason once per
distinct invalid content, never the file's contents.

Federation needs Callosum on every computer, for member ids, pairing and on-demand
calls between vaults. Without it, a vault works alone: sign in on each computer with
`ck auth login`, so each computer holds its own refresh token. Never copy
`store.db`, the key file or a login's tokens to a second computer: providers that rotate
refresh tokens revoke the whole login when two holders refresh it. A static API key does
not rotate, so storing the same key on both computers with `ck auth put` is safe.

Keep each rotating login on one home vault A. Each vault learns its own canonical member
id (`fed-computer:<32 lowercase hex>`) from Callosum. After `ck callosum start-anew` the
computer has a new id, and the vault uses it as soon as Callosum names it. Pair the computers in
Connected Devices. When the first vault switch turns on, the vault prepares its transfer key
by itself, and Callosum announces the public half. You don't need `ck auth transfer init`
for this. `ck auth federation self <own-member>` sets the id by hand while Callosum isn't
running; Callosum's own answer replaces it later. Do not replace a healthy transfer key to
change the id.

#### Switches the vault turns on by itself

Six switches decide whether your own phone, desktop app and paired computers can use a
vault. They are on unless you turned one off:

| Switch | What it allows | Turn it off |
|---|---|---|
| `federation.member_mapping` | Paired computers and phones use this vault | `ck auth federation mapping off` |
| `secret.phone_mapping` | A paired phone approves requests, saves secrets, and changes sign-ins and keys; the Alfonso app on a paired computer approves requests and changes sign-ins and keys | `ck auth secret phone-gate off` |
| `secret.desktop_confirm` | The Alfonso app on this computer approves requests | `ck auth secret desktop-confirm off` |
| `secret.multi_host` | New secrets with several hosts or sites, or a wildcard | `ck auth secret multi-host off` |
| `secret.local_programs` | Secrets for programs on this computer, such as sudo | `ck auth secret local-programs off` |
| `secret.basic_auth` | New secrets for HTTP Basic sign-in | `ck auth secret basic-auth off` |

At each start, the vault turns on every one of the six that has never been set. The audit
log shows the same operation as the command, with the actor `vault`, and the vault log says
how many it turned on. A switch you turned off stays off, and the vault leaves a damaged value
alone. If the vault can't store the switches, it starts without them, logs `could not turn on
access for the person's own devices` with the reason, and tries again at its next start.
Before the first start of a new vault, `status` reports off.

A change takes effect without a restart. Turning member mapping off restores the
bearer-secret boundary described under capability handles, not a safe way to share tokens.
An older binary cannot open the migrated store; roll forward or restore the snapshot
with the older binary, losing subsequent writes.

On A, B's Callosum vault-sharing switch turns on when the two computers pair. The switch
means **B may use A's vault**, not the reverse. A's daemon creates four pairing-bound grants for
`fed-computer:<B>`: `remote_read` on the categories `llm-provider` and `connector`, and
selector-free `secret_use` and `transfer_deliver`. Turning the switch off revokes those grants; disappearance, re-pairing
or changing to a non-computer class revokes obsolete switch grants too. A live switch
can change when the vault's declared operations change; the daemon follows either
direction without requiring another operator action. A failed discovery or malformed
snapshot changes nothing. The watch reopens with a full read after a connection loss.

`ck auth member list` shows `operator` or `sharing_switch` as each row's source.
Existing and manually written operator rows are left alone, even on switch-off.
Manual `member revoke` refuses switch rows: use
`ck callosum share <device> claustrum/vault off` instead, since the reconciler would
otherwise recreate them. To authorize a narrower or additional selector manually, use
`ck auth member grant --member <B> --operation remote_read --id <login-id>` (or
`--category <category>`). On B, run `ck auth remote add --id <login-id> --home <A>`.
B's modules need their own local read grants. `ck auth remote list` shows home/version/
fetch outcome; `remote remove --id <id>` removes a manual copy. Removing and adding
a copy does not move the sign-in. `ck auth move` needs a copy that arrived through
the shared login list (`source home_watch`) and permission for A to read it from B
after the move. A manual copy does not meet that requirement.

If the login is absent, compare its categories on A with B's `remote_read` grants
on A. For example, `devin-native` matches neither `llm-provider` nor `connector`. Don't add
`llm-provider` to make a login appear: that would also grant access to programs
allowed to read all model sign-ins. `ck auth sync status` reports saved items,
not delivery of login lists. If the copy exists but its last fetch says `not_found`,
check `ck auth events` on A for the refusal reason.

Pairing a computer turns its vault-sharing switch on, and so does re-pairing it; the
switch covers operations the vault declares later too. Turn it off per peer to stop sharing.
After a re-pair or trust-backup restore, re-grant manual rows: old pairings do not apply.
Repair a home login on A, then poll B's `get_scoped`: a copy that you added by hand learns
of the repair only at its next use. An automatic copy learns it from A's login list. A cached access token can remain usable for at most 300 s after grant revocation.

For Fonso secrets, one vault is the home for the whole account. On each vault run
`ck auth secret home show` to see the stored setting and the role it resolves to, and on
every non-home vault run `ck auth secret home set <home-member>` (or `self` on the home).
`set <member>` needs the running daemon and is refused for an unpaired member; it is
refused with the blocking counts while the vault still holds Fonso secrets, grants, flow
grants or pending requests, and refused `secret_home_elsewhere` is what that vault's phone
operations and `ck auth secret put` answer until the setting points at the home. On the
home, each member computer needs the vault-sharing switch or a manual
`ck auth member grant --member <m> --operation secret_use` (selector-free,
pairing-bound like `transfer_deliver`); without it the home
refuses that member's forwarded calls with the uniform `not_found`. After a re-pair,
re-grant. A remote-role vault forwards `secret.use` and the two flow ops and relays the
home's answer; a vault that is not the home-role vault answers an inbound forward with
`not_found` and never re-forwards, so a misconfigured two-way pairing ends after one hop.
The phone finds the home through `secret.home`, and only after the forwarded approval
statements (`ck-secret-use-statement/v2` and `ck-secret-flow-statement/v2`) and
`secret_home_elsewhere` are deployed to every vault does an operator set the member
setting on any non-home vault.

When the first vault switch turns on, a missing transfer key and its public-key read
grant to `reserved:callosum` are prepared automatically, exactly as by transfer init.
This step never changes member mapping or a self member id you set, and it never replaces
an existing transfer key. `ck auth secret phone-gate status` shows member mapping.

For a static credential, B's vault-sharing switch for A already lets A deliver a sealed key
to B's queue. With the switch off, B grants A `transfer_deliver` without a selector. Sending
and accepting a key remain manual. A runs
`ck auth transfer send --id <id> --to <B>`. At Careful, A asks you to verify it's you first:
B gets the key itself and keeps it. B inspects `ck auth transfer receive` and runs
`ck auth transfer accept <transfer-id> --from <A>` or `reject <transfer-id> --from <A>`.
Nothing becomes a credential on B before accept. A uses
`ck auth transfer send --resume <transfer-id>` after uncertainty or to learn acceptance;
it resends identical sealed bytes. Do not create a new send merely because an acknowledgement
was lost. If the key was deleted or replaced on A in the meantime, also by sync, `--resume`
sends nothing and says so; `send` gives B the current key. Transfers are operator-approved copies, not ongoing synchronization.

Outbound admin operations require the running daemon (`federation_requires_daemon` offline).
If a transfer key is damaged and found off `active`, use `ck auth transfer init --replace`.
An active key is protected. Recovery rejects pending rows and abandons that vault's outgoing
rows, printing their ids; abandoned rows cannot resume. Use fresh sends with fresh transfer
ids. An already accepted identical envelope still deduplicates after either key changes.

### Account worker-token grants

`ck auth grant` and `revoke-grant` accept `--selector-kind audience --selector
cortexkit-runners --operation account_token` for reserved or enrolled principals.
`account_token` is valid only with `audience`. Selectors are exact, never wildcard
or category coverage. For the runner module `ck-motor`:

```sh
ck auth grant --principal reserved:ck-motor --selector-kind audience --selector cortexkit-runners --operation account_token
```

For hosted message-hub tokens, grant only to ck-bus: `ck auth grant --principal reserved:ckbus --selector-kind audience --selector cortexkit-hub --operation account_token`.

For cloud backup, only Backup and Restore (`reserved:engram`) may hold the
`cortexkit-account:backup-enable` and `cortexkit-account:backup-read` grants. They
are separate. The enable grant allows Engram to ask the vault for a five-minute
token after “Verify it's you”; it does not let Engram turn on backup by
itself. The read grant uses the usual worker token cache without prompting. A
hand grant to another principal is refused as `backup_audience_reserved`.

`ck auth grants` renders these rows with `token` in REACHES rather than a credential
count. The grant authorizes `credential.account_token`, not arbitrary signing or
retrieval of the machine key. The machine must already be enrolled by `ck account
login`; an `account_login_required` refusal means re-run that command. Service
`machine_revoked`, `machine_not_found`, and `account_not_active` also require
operator re-login. Periodic mints are in-memory only; first uses and mint refusals
are trimmable `auth_events`, not repeated HMAC-chain appends. Each confirmed
backup-enable issuance is the exception: it is recorded in the audit chain before
the token is returned. Full wire and retry
semantics are in [the account-token wire contract](wire-contract-v1.md#12-account-worker-token-credentialaccount_token).

### Account identity grant for the chat gateway

To let Wernicke read only the account this computer is signed into, grant:

```sh
ck auth grant --principal reserved:wernicke --selector-kind audience --selector cortexkit-account --operation account_identity
```

This grants `account.identity`, not a worker token or signing authority. It is a
local read and uses the same enrollment as `ck account login`. `ck auth grants`
shows `account` in REACHES. Revoke with `ck auth revoke-grant` and the same tuple.

## Desktop confirmation

On the vault's own computer, the signed CortexKit desktop app can answer a vault
card without a phone signature. The vault builds the prompt from the stored card;
the daemon asks you to verify it's you (Touch ID or the computer's password). The vault applies the
answer only after confirmation and only if the card is still valid. A decline or
unavailable prompt leaves the card unchanged and answerable. Only the secrets
home can approve. The vault must have its own federation member id.

```sh
ck auth secret desktop-confirm status
ck auth secret desktop-confirm on
ck auth secret desktop-confirm off
```

The persisted `secret.desktop_confirm` switch is on unless you turned it off
([Switches the vault turns on by itself](#switches-the-vault-turns-on-by-itself)). Until the
vault knows its own member id, which it learns from Callosum, `secret.home` reports the mode
`off` and the app offers no confirmation. A change runs
through the usual authenticated admin path and is audited as
`secret_desktop_confirm_set`; `status` takes no writer lease and repeating the
stored state writes nothing. Turning the switch off stops new confirmations
and prevents an open prompt from committing while the switch is off. It does not
revoke grants. While it is off, the app on this computer cannot approve anything:
every answer is refused with `not_found`.

Approval audit rows use `desktop_confirmed:fed-computer:<32 hex>` as the actor.
A card with several signed things shows `desktop_signed:fed-computer:<32 hex>`: there the app
asked the person once and signed the whole card with this computer's approval key.
For secret grants, the grant row keeps the same approval-envelope hash as the
audit row that names the approver. No prompt text is logged.
