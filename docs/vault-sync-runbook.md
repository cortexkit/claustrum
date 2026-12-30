# Vault item sync runbook

Use this runbook to set up vault item sync, resolve a duplicate, remove a
computer, or bring a restored vault back into sync. For the on-wire format, see
[Vault item sync (v1)](wire-contract-v1.md#vault-item-sync-v1).

## Set up sync and check it

1. Before deploying the sync build, take a [vault backup](operator-runbook.md#10-backups-and-restore)
   on each computer. The migration is forward-only. Keep the pre-migration
   snapshot for rollback before sync runs, not as a sync restore source once
   the fleet has synced. Deploy fleet-wide safety levels before deploying this
   build. Before shipping, check that the Alfonso Desktop and iPhone apps read
   listings with and without duplicates, and that resolution works in Alfonso
   Desktop.
2. Set up [federation and hub access](operator-runbook.md#federation-setup-and-recovery).
   Pair the computers in Connected Devices. Member mapping is on unless you
   turned it off (`ck auth federation mapping on` turns it back on). Each vault
   must have login sharing on and list the other computer under its `vault`
   share; check both directions if you expect two-way sync. A binding alone is not enough. For the local
   `login_sharing` setting and an approved config gate, see
   [Keep this computer's vault separate](operator-runbook.md#keep-this-computers-vault-separate).
3. Run `ck auth sync status` on each computer (`--json` for a script). Check
   that peers have written and applied lists and that no current condition is
   blocking sync. On first start, each vault publishes its own eligible,
   readable rows. Equal values converge to one item; different values under
   one name can become a [duplicate](#choose-between-duplicates).

**What syncs:** agent secrets, and `api_key`,
`cookie`, `dsn`, `opaque` and `token_key` credentials without refresh adapters
or OAuth. SSH signing keys, OAuth logins, other signing and KEM
keys, module secrets, capability handles, enrollments, grants, pending requests,
settings, deposit receipts, and master and recovery keys don't sync. Observed
identity and plan details stay local too, except the account id of a key that is
useless without it (Cloudflare Workers AI). OAuth refresh and serving, `secret.use`,
forwarding, `secret.home`, grants, approvals and phone deposit rules are unchanged.
An incoming change applies without a local approval prompt, also when it puts a key into
another group and so lets programs here use it. The safety level of the computer where
the change was made counts, or the one set for all your computers. The local safety level
still governs local `ck auth` operations.

**Sudo passwords** sync too, but each works only on the computer where it was saved. Every
computer can have its own secret named `sudo`; they never become duplicates. The other
computers list it with the computer it works on, and can't use it or ask for it:

```sh
ck auth secret list
ck auth secret delete --name sudo --computer <computer=... from the list>
```

The second command deletes it everywhere, also on its own computer. To keep a sudo password on
one computer only, run `ck auth secret this-computer-only --name sudo` there. Vaults before
v0.7.0 don't get these passwords from the others until they are updated.

**While a computer is offline:** local writes still take effect, including
automatic imports. A vault publishes only the items it owns in a full list
sealed to each verified recipient. Editing a peer's item creates an owned item
and replaces the exact peer version it saw; deleting a peer's item names the
exact version too. A concurrent edit can therefore survive a delete. If a local
row stops being eligible, the vault removes it from sync but keeps the local
row. An ineligible local row can also block an incoming item of the same name;
the item appears once the local row is gone. The same holds for a key or secret marked
"this computer only": once it is deleted here, or its mark is cleared, the other
computers' value arrives.

**A key you switched off stays off.** `ck auth logout --id <id>` applies to this
computer. A change made on another computer, even a new value, does not switch the key
on again here. Use `ck auth reactivate --id <id>`, or save the key here again.

**To pause:** turning off `secrets_sync`, mapping or login sharing stops sending item values
and applying lists; `ck auth status` says which setting it is. A phone can still make every
change that doesn't travel by sync. Deleting a synced key, its plan, its charge label and the
choice between two versions wait until the sync is on again (`sync_not_ready`). Pausing does
not delete synced item rows. The last good lists stay frozen. If an empty abandonment list already has a reserved generation, the
vault sends that value-free list before `ended`. If a startup check is pending,
the vault leaves any existing outgoing entry in place rather than letting
`ended` erase evidence of a restore. Turning off the `vault` share for a peer
freezes that peer's list as well. This is different from the cleanup of automatic
shared-login copies. After sharing resumes, the vault runs any pending startup
check and catches up from current lists without replaying every missed update.

### Read sync status

Compare written and delivered generations on the sender with read and applied
generations on the receiver. Also check item, note and duplicate counts, refusal
counters, and the current conditions. Idle vaults need not send another list
just to acknowledge an applied generation. Status shows ids and counts, not
secret values. `sync_degraded` means at least one current condition other than
`key_missing` holds.

| Condition | What to check |
| --- | --- |
| `key_missing` | Usual after pairing, until one hub is chosen for both computers, or while the other computer hasn't started its vault yet. Nothing to repair here. |
| `key_unverified` | A published key could not be verified. Update CortexKit on both computers. No list is sent or applied before verification. |
| `update_needed` | A newer CortexKit on the named computer changed at least one key in a way that this version can't read, or sent a deletion that it can't read. Update CortexKit on **this** computer; nothing has to be sent again. Until then such a key goes on with its earlier value and can't be changed or removed here (`sync_update_needed`), and all other keys sync as usual. `ck auth list --json` marks it with `sync.update_needed`. |
| `list_too_large` | The entire encoded hub value, including signature and sealing overhead, must fit in 262,144 bytes. The vault first leaves out the oldest remembered deletions that every current computer has confirmed (`old_deletions_left_out` counts that and needs no action). If the list is still too large, it isn't sent. Check which local items can safely be retired; a delete can propagate. |
| `own_item_unreadable` | The writer can't open an owned item. It does not publish a list that silently omits the item; peers keep their last good list. Check vault health and the local backup before changing rows. |
| `list_rejected`, `history_regressed` | The whole list is wrong, not just one key in it: a key that this version can't read is `update_needed` instead. The bad list didn't change any rows or advance the applied generation. Check both vaults' status for a key or restore problem. A valid applied list clears the condition. |
| `ineligible_collision` | The name matches an ineligible local row. Decide whether to retain that row; sync doesn't overwrite it. |
| `retained_unreadable`, `handover_unavailable` | See [Remove a computer](#remove-a-computer-hand-over) for what happens if a retained list can't be read. |
| `removal_target_unavailable` | The former box is claimed or ambiguous, or its last verified key is unavailable. The vault takes over the removed computer's keys, but does not send an end marker to that address. |
| `generation_exhausted` | The sender cannot advance that recipient's generation. Escalate rather than editing counters or hub entries. |

| Audit operation | When it is written |
| --- | --- |
| `sync_apply` | A verified list creates, updates or removes a local row. |
| `sync_repair` | A live sync item repairs an unreadable local row. |
| `sync_replaced` | A peer's replacement note causes the vault to retire an item it owned. |
| `sync_handover_stale` | Newer source history or a deletion makes a copy created during hand-over or restore stale. A replacement note masks the copy. |

A recipient's fleet signing key identifies its stream locally; the envelope binds
the recipient's hybrid key, not its fleet key. If the recipient changes only its
fleet key, the vault replaces an outgoing value known to be from the previous
stream without treating its generation as evidence of a restored backup.

## Choose between duplicates

If two computers create or edit the same name before they see each other's
changes, different values can remain live. After a removed computer's values
are handed over or a backup is restored, one computer can also own several
different values of the same name; the vault keeps them all until you choose.
Until you choose, each computer goes on with the value it already uses. A key in use
doesn't change because another computer joins or sharing pauses. If the computer that
owns the value changes or deletes it, the others that use it follow. A computer that
uses none of the values yet takes the earliest, by creation time and then by item id.
Two computers can therefore use different values until you choose.

Look under the name in Desktop's **Secrets** or **Sign-ins & keys**, or run
`ck auth secret list` for secrets and `ck auth list` for credentials. The
listings show each item id, version, owning computer and creation time, and mark
the item in use. `ck auth list --json` exposes `sync.items` even for just one
live item, and `sync_conflict` only for different values. The human CLI lists
can still show inventory without the master key, but can't review the synced
items. No listing shows an item value or digest. Equal values merge without a
choice.

Pick a currently listed candidate in the desktop app, or run:

```sh
ck auth sync resolve --id credential:opaque:example --keep aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

For an agent secret, use `--id secret:<name>`. Use the item id, not the owning
computer's id. If the candidate is stale or belongs to a different name, the
resolve writes nothing; refresh the listing before choosing again. Resolution
is a new edit and propagates when peers are connected. If two computers pick
different values while apart, the duplicate can reappear. Coordinate one
choice after both computers catch up.

If you want different values on purpose, mark the name "this computer only" on one
computer. It keeps its own value, and the others keep theirs and no longer show a
duplicate because of it. The vault asks you to choose first only if it also keeps
another value of that name for a computer you removed.

## Edit or remove a synced value

Once the vault has a Computer Box ID and a name has a live item, replacing it,
editing synced metadata, or removing it affects all your computers. Current
clients include the item IDs and versions they reviewed. The CLI reads them
itself and prints the scope; there is no extra flag. If the set changes before
the write, nothing is changed; refresh the inventory and try again. When a name
has different live values, resolve it before editing or removing it. An older
Desktop or phone that cannot review the set cannot make the change. Phone Build
524 cannot approve a synced delete; use an updated Desktop or `ck auth secret
delete` instead. A phone delete signed before sync does not override this rule.

Module updates still use their existing rules. An admitted module cookie
re-deposit can replace a conflicted value and retire the other versions; it does
not prompt a person to choose one. A local authentication failure report leaves
the synced values alone. A sealed transfer can still create a fresh name, but
cannot replace a name already managed by sync.

## Remove a computer (hand-over)

1. If the computer is still available, leave it sharing long enough for at
   least one remaining vault to apply its latest list. Check sync status on
   both ends; a value none of the remaining vaults received cannot be handed
   over. Keep the remaining vaults connected if possible.
2. Confirm removal of the computer in Connected Devices. Turning off
   sharing, temporarily losing a binding, or forgetting a phone's local
   pairing is not a confirmed removal. Those actions do not hand over items.
3. Check status and inventory on the remaining vaults. Each vault that kept
   a readable list of the removed computer takes ownership of its live
   values as new items, or uses an equal item it already owns. The equal
   copies merge, and a computer that joins later can receive the values from
   their new owners. If another value is already live under the same name,
   [resolve the duplicate](#choose-between-duplicates) once the hand-over settles.

The vaults take over the values even if another computer uses the former box by now.

A removed computer stops receiving updates. The vault can send an `ended`
notice to its last verified key only if the former box is still unclaimed.
Neither removal nor `ended` erases its local copies. Its sudo passwords stay in the lists of the
others until you delete them there. If the computer was lost
or stolen, rotate credentials and secrets that it already had, using the
provider's revocation or rotation procedure as appropriate.

If a vault can't open the removed computer's retained list, that vault cannot
hand it over. Check `retained_unreadable` and `handover_unavailable` even after
the binding is gone. Rows backed only by that unreadable list remain local on
that vault; they won't reach a new computer by hand-over. Other writers' items
still apply normally. Check whether another remaining vault holds a readable
copy, or arrange to re-create the missing values from a trusted source. Don't
clear `handover_unavailable` until you've accounted for the affected rows.

## A paired computer with a new, empty vault

Connected Devices keeps this computer's identity in the vault. If the vault folder is lost
and an empty vault takes its place, Connected Devices doesn't start: "this computer's
identity is missing from the vault". Put the old vault folder back if you have a copy of
it from this computer. Otherwise let the computer start as a new one:

1. Run `ck callosum start-anew` with the Connected Devices version after 0.1.13,
   and confirm the vault's question. The command keeps any old vault identity and
   moves the Connected Devices folder aside. With an older version and an empty vault,
   stop CortexKit (`ck stack stop`), move the folder aside by hand, and start CortexKit
   again (`ck stack start`). The folder is `~/.local/share/cortexkit/callosum`, or
   `callosum` in `$XDG_DATA_HOME/cortexkit`; on Windows `%LOCALAPPDATA%\cortexkit\callosum`.
2. Sign in with `ck account login --pair`, and pair your other devices again.
3. Remove the computer's old entry on another computer in Connected Devices.

The other computers keep the keys it had shared, take them over, and send them back to it,
also if they were off at the time. Keys that no other computer had received are gone, and so
are keys kept on the lost computer only.

Update all computers. A computer with an earlier version can still read the empty vault's
first list as a deletion if the hub has lost the old vault's entries.

## The vault of another computer

Don't put the vault of a lost computer in the place of a new computer's own. It holds the
lost computer's identity, so Connected Devices doesn't start with it: "identity differs from
recorded public identity". Moving the folder of Connected Devices aside doesn't help here:
the new computer would take the lost one's identity, and two computers with the same one
push each other out.

On a new computer, sign in to your account, pair it, and let the others send it their shared
keys. Sign in again to the services, and add the keys that nobody else has. To look into the
old vault without using it, open the folder where it is:
`ck auth recover --data-dir <folder>`, then `ck auth list --data-dir <folder>`. If you have a
full backup of the lost computer, you can restore that computer as a whole instead, with its
vault, its keys and all of CortexKit's folders.

The lost computer's sudo passwords don't work on the new one. The vault notices the other
computer at its start. It lists the synced ones for the lost computer. One that was kept there
only stays in the list with a hint to delete it.

If you already put such a vault in place, the new computer's own vault can come back. Its key
is kept for the folder that `recover --set-aside` printed, so its files belong in there:

1. Stop the vault: `ck module stop claustrum`.
2. If that vault has no recovery key yet, make one:
   `ck auth recovery-key create --data-dir <that folder>`.
3. Move the lost computer's vault folder away, and give the new computer's folder the usual
   name, `claustrum`.
4. Run `ck auth recover --set-aside` and enter the recovery key of step 2. The lost computer's
   key stays kept as well.
5. Start the vault again: `ck module start claustrum`.

## Go back to an older vault version

Vaults that don't know ports and IP addresses in a secret's rules refuse a whole list that
contains one. The others don't send them such secrets until they are updated. After a step
back they still do, because the newer vault's features entry stays on the hub. Before
installing an older version, delete every secret with a port or an IP address, or mark it
with `ck auth secret this-computer-only --name <name>`. The same holds for a Cloudflare
Workers AI key with its account id: delete it, or mark it with
`ck auth this-computer-only --id <id>`. Sudo passwords of other computers need nothing: v0.6.0
holds them back unread and shows `update_needed` until it is updated again.

## Restore a vault (abandonment)

1. Prefer a recent backup. One from before the first exchange works too, but every
   key changed since then becomes a duplicate. Follow
   [Restore the vault](operator-runbook.md#restore-the-vault) with the vault
   stopped and with the matching master key or recovery path. Never run the
   restored copy beside the original. Do not copy the restored store onto
   multiple computers.
2. Bring the restored vault and as many current sync peers as possible online.
   Check member mapping and the applied login-sharing setting. The restored
   vault checks its hub entries and the latest verified lists from its current
   sync peers before publishing a list. With sharing off the check waits until
   sharing is on. A peer can also report a restore signal after startup.
3. Check `ck auth sync status` for the abandonment id and any rows waiting
   for particular peers to hand them over. On a detected restore, the vault
   retires its old owned items. Peers hand over the live values they kept from
   that writer. The restored vault keeps a value under a new id unless a peer
   reports a newer version, or reports this version deleted. A temporarily held row can still be in use while its hand-over
   is pending. Status and the listings should settle as peers catch up; check
   for [duplicates](#choose-between-duplicates) before choosing what to keep.

### Accepted restore limits

- **An edit never received can't be recovered by sync.** A value written on
  the restored vault after the backup and never received by a peer is lost.
- **A forgotten deletion can come back.** After 400 days, each vault
  forgets a deletion unless a retained list still holds the item at or below
  that version. If no answering peer remembers the deletion, the restored
  vault can keep the old value as a new item. Check for retired credentials
  and delete any that have returned.
- **A late signal can't undo an omission already applied.** If the restored
  vault sent a list omitting some items before detecting the restore, those
  items stay deleted on the peers that applied the omission.
- **A backup forgets "this computer only" marks made after it.** Marking a key told
  the other computers to delete it. A backup from before the mark is then told that the
  key was deleted, and removes it. Note the value before you restore such a backup.
- **A backup from before the first exchange** has no record of what was shared. The
  restored rows and handed-over rows merge where equal and become duplicates where they
  differ.
