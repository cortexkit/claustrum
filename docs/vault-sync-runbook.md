# Vault item sync runbook

Use this runbook to set up vault item sync, resolve a duplicate, remove a
computer, or bring a restored vault back into sync. For the on-wire format, see
[Vault item sync (v1)](wire-contract-v1.md#vault-item-sync-v1).

## Set up sync and check it

1. Before deploying the sync build, take a [vault backup](operator-runbook.md#10-backups-and-restore)
   on each computer. The migration is forward-only. Keep the pre-migration
   snapshot for rollback before sync runs, not as a sync restore source once
   the fleet has synced. Deploy fleet-wide safety levels before deploying this
   build, and get the listing and resolve samples below to Desktop and iOS
   readers before shipping.
2. Set up [federation and hub access](operator-runbook.md#federation-setup-and-recovery).
   Pair the computers in Connected Devices and enable member mapping on each
   vault (`ck auth federation mapping on`). Each vault must have login sharing
   on and list the other computer under its `vault` share; check both directions
   if you expect two-way sync. A binding alone is not enough. For the local
   `login_sharing` setting and an approved config gate, see
   [Keep this computer's vault separate](operator-runbook.md#keep-this-computers-vault-separate).
3. Run `ck auth sync status` on each computer (`--json` for a script). Check
   that peers have written and applied lists and that no current condition is
   blocking sync. On first start, each vault publishes its own eligible,
   readable rows. Equal values converge to one item; different values under
   one name can become a [duplicate](#choose-between-duplicates).

**What syncs:** agent secrets that are not local-program secrets, and `api_key`,
`cookie`, `dsn`, `opaque` and `token_key` credentials without refresh adapters
or OAuth. Sudo secrets, SSH signing keys, OAuth logins, other signing and KEM
keys, module secrets, capability handles, enrollments, grants, pending requests,
settings, deposit receipts, and master and recovery keys don't sync. Observed
identity and plan details stay local too. OAuth refresh and serving, `secret.use`,
forwarding, `secret.home`, grants, approvals and phone deposit rules are unchanged.
An incoming change applies without a local approval prompt; safety levels still
govern local `ck auth` operations.

**While a computer is offline:** local writes still take effect, including
automatic imports. A vault publishes only the items it owns in a full list
sealed to each verified recipient. Editing a peer's item creates an owned item
and replaces the exact peer version it saw; deleting a peer's item names the
exact version too. A concurrent edit can therefore survive a delete. If a local
row stops being eligible, the vault removes it from sync but keeps the local
row. An ineligible local row can also block an incoming item of the same name;
the item appears once the local row is gone.

**To pause:** turning off mapping or login sharing stops sending and applying
item lists; it does not delete synced item rows. The last good lists stay frozen.
Turning off the `vault` share for a peer freezes that peer's list as well. This
is different from the cleanup of automatic shared-login copies. After sharing
resumes, the vault runs any pending startup check and catches up from current
lists without needing to replay every missed update.

### Read sync status

Compare written and delivered generations on the sender with read and applied
generations on the receiver. Also check item, note and duplicate counts, refusal
counters, and the current conditions. Idle vaults need not send another list
just to acknowledge an applied generation. Status shows ids and counts, not
secret values. `sync_degraded` means at least one current condition holds.

| Condition | What to check |
| --- | --- |
| `key_unverified` | Check the peer's binding and that it is publishing its sync key. No list is sent or applied before verification. |
| `list_too_large` | The entire encoded hub value, including signature and sealing overhead, must fit in 262,144 bytes. No partial list is sent. Check which local items can safely be retired; a delete can propagate. |
| `own_item_unreadable` | The writer can't open an owned item. It does not publish a list that silently omits the item; peers keep their last good list. Check vault health and the local backup before changing rows. |
| `list_rejected`, `history_regressed` | The bad list didn't change any rows or advance the applied generation. Check both vaults' status for a key or restore problem. A valid applied list clears the condition. |
| `ineligible_collision` | The name matches an ineligible local row. Decide whether to retain that row; sync doesn't overwrite it. |
| `retained_unreadable`, `handover_unavailable` | See [Remove a computer](#remove-a-computer-hand-over) for what happens if a retained list can't be read. |
| `generation_exhausted` | The sender cannot advance that recipient's generation. Escalate rather than editing counters or hub entries. |
| `presync_restore` | The restored copy predates sync and cannot publish. Follow the [restore instructions](#restore-a-vault-abandonment). |

## Choose between duplicates

If two computers create or edit the same name before they see each other's
changes, different values can remain live. Until you choose, the vault serves
the earliest candidate by creation time, breaking ties by item id. The listing
shows which candidate is in use, its owning computer, and when it was created;
it never shows any candidate value. Equal values merge without a choice.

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

A removed computer stops receiving updates. The vault can send an `ended`
notice to its last verified key only if the former box is still unclaimed.
Neither removal nor `ended` erases its local copies. If the computer was lost
or stolen, rotate credentials and secrets that it already had, using the
provider's revocation or rotation procedure as appropriate.

If a vault can't open the removed computer's retained list, that vault cannot
hand it over. Check `retained_unreadable` and `handover_unavailable` even after
the binding is gone. Rows backed only by that unreadable list remain local on
that vault; they won't reach a new computer by hand-over. Other writers' items
still apply normally. Check whether another remaining vault holds a readable
copy, or arrange to re-create the missing values from a trusted source. Don't
clear `handover_unavailable` until you've accounted for the affected rows.

## Restore a vault (abandonment)

1. Use a backup that includes sync state, not the pre-sync snapshot. Follow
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
   that writer; a value no answering peer reports holding or deleting can be
   kept by the restored vault under a new id. Values reported only deleted
   are removed. A temporarily held row can still be in use while its hand-over
   is pending. Status and the listings should settle as peers catch up; check
   for [duplicates](#choose-between-duplicates) before choosing what to keep.

### Accepted restore limits

- **An edit never received can't be recovered by sync.** A value written on
  the restored vault after the backup and never received by a peer is lost.
- **A forgotten deletion can come back.** After 400 days, each vault can
  forget a deletion unless a retained list still holds the item at or below
  that version. If no answering peer remembers the deletion, the restored
  vault can keep the old value as a new item. Check for retired credentials
  and delete any that have returned.
- **A late signal can't undo an omission already applied.** If the restored
  vault sent a list omitting some items before detecting the restore, those
  items stay deleted on the peers that applied the omission.
- **A pre-sync snapshot is not a sync restore source.** If the vault detects
  a pre-sync restore before publishing, it reports `presync_restore` and
  publishes no item list. Restore a later backup, or remove the computer and
  join again. If the signal comes only after it has published (for example,
  after a hub reset removed the earlier entries), it abandons instead. The
  restored rows and handed-over rows then merge where equal and can become
  duplicates where they differ.

## Synthetic samples for release hand-off

These are synthetic JSON samples, not captures from a running vault. They
contain no real secrets. The [wire contract](wire-contract-v1.md#vault-item-sync-v1)
defines the format and the authorization boundary.

### ENTO and SUBC: hub entries

Use the following sequence in `vault-synced-items`: a signed key, a sealed list,
and a sealed `ended` replacing that list. Check that the signed `body` and its
`aad` stay strings and survive transport byte for byte. The cap applies to the
entire encoded wrapper. For examples with hand-over notes and nonempty
recipient feedback, see the [list plaintext contract](wire-contract-v1.md#list-plaintext).

For this sequence, the synthetic writer's raw fleet-record Ed25519 public key
is `Xio2Bsobqf9vTy7ssPzzf4n3rAZ5yU0SkbJ4Unx/cBU=` (padded standard
base64). The hub names below use the full box ids. These values are for
parser and storage tests only; private keys are not included.

**Writer key** at `11111111111111111111111111111111.key`:

```json
{
  "v": 1,
  "body": "{\"box\":\"11111111111111111111111111111111\",\"machine_id\":\"11111111111111111111111111111111\",\"key_id\":\"500e58b85ddf542f82a9c2f7a43114f3\",\"ml_kem_768_public_b64\":\"ksoG5psRtlfPNDNco1BQToQh2MxU+kkZKqsPGjwxlTjAC1S2XODMLkh39bY5VqQ/5RaHnlF4BuIgIrzAcRgzDMuM7SiipDiV1+ur6Dq8DDoj5gqgjwuwX9ZJd7F3IKYYf6BTHItUtMB8m6hy5vMKzcoIxvEvIap23oJHcIDDp3VQHgDOQviu03p2Afmu8zKWAecsQwc1AgUagMm8z8eel1S85io4ihIYmtqzKthnXnC9LCN+l5E+PdtTYSoPVksxmYoREAAsAHA4cMaoGnNcJfVoX7KaEPZafnAt0KmC9KIUr+csxQyWNmNwD6UQH/xTJYCI7aCOtrxRpzRx+QzD1rF5NdCZoimAHuogJKiMbdnILOxlggujWzETTplcj9bG35rBwewoY0tbT7K/KWF5U1B9SBiJWsdUnPB911YdQ9BXYeCR6ZMdRFqiq6e3dRprpXM8XDi01AJm1RQYUChzBMQfvWY7XUaE16FOXdq+oqtiDIGk9zYIy8u047C6TFZDGLyQoriSYPEBmiaeWZW3Plk4w6wMA4hUEZyJfqpIIqAPa4NvcBS7bso8LMAlbHytP4oEnueu4fxhjhB3aUBeCpi4bbiuOxMhX2adIZdh8Ri6HrleE6GRjlIEGtuz5mM1MZms38spw/edFki2/9ucf0FBEcustBOymraeLQAldTdIZzABYhU1gaAaV1kl/KAd5/bIF1VD22FdLQPE1+TDwZQPGEkbD6ZFJKtDR2XNQOZt80FLMQC9jdyJAMpmvOMYaWiJ68Ny+ZxWiWF5fsgtdfdLYYnLzluh+LFp1SqKj4wR3QO7CnZjW0Sd0QG4tptmoqxBGWobXJkKFsVCD8YB4OOdNRGdz8q3Q1Qp/3CNM+ZHQ3sUQ8e/VEOS3GjFr0dMJjJMTnqwKml+00YAD9OQmbSALPYa5VGCUZIBhEgKwFWAm9RYFfedC/uBg1pzDewQfBw3qFWQeyKsPfV8QoelachEWosAiME820pmPWl5Gdo/OhGeHNrAn1hHiXogIdKIZsenfGESHLE/v3Q9D4INH1KivaUhRXdHxLCATOc1QkS+3cEu6MMIbaog+/Mx4vNxncBCsvBEUwjB1Rqp/0y0wMuwt2uMcHquExg7vDYAhOkqwTeOwrM8CLK+rCy9STOTjRyrNQi0yVJfkSVcPUZn8zF5Bskey5N3yfcGlJUI9PSGNDyK1qM/nwlc31FNcKHK0UBvl6ZaJ/i3PmpSaHS7uxOSzEQ1U8YxTDCSYGxNlVSgNWBJbmLE7+VTRKgemOgX+hd8Jsl7g3RBW9nEEHtDQukbcxCYLEiX9nxg2tc+7idWrWJatWAKqgxVerqO4Ug0PQdFnuGHfZC+l9izDlGS3wWihRef5lm8WERuLqNuYZnN56o+nKVubQZYnfpak0XBeIsJVttq+hJCDHlwnbgP8IGBAXCjfMcyb4KqsOy02MHDFKQEEzYg9/d3Y3Z9UKWfV2lSXCYur+EXVKoiJiIlOlDLBqnAZeJ8SlauXRNc+3sKPNgaUDQgPqS2MhDGRwXIeLkebiuWquIxZw9yrUX6NeP/QN33r0xrNhc8WFX4LbI=\",\"x25519_public_b64\":\"woVR1aiBPftSH6c4l9KiCXtuDWd4Nsq+1f+LArSO/Wc=\"}",
  "signature_b64": "7Df6N798H54OedD0BpHlpFLVm4w2hfPX1OiYe6NQRJbevmgprBIcX9F5vi283zeKIs20ZVNxcR68bwkomCdHBw==",
  "key_id": "a55b9f9f712118bc"
}
```

**List, generation `"42"`**, at
`11111111111111111111111111111111.22222222222222222222222222222222`:

```json
{
  "v": 1,
  "body": "{\"aad\":\"{\\\"writer_box\\\":\\\"11111111111111111111111111111111\\\",\\\"recipient_box\\\":\\\"22222222222222222222222222222222\\\",\\\"writer_machine_id\\\":\\\"11111111111111111111111111111111\\\",\\\"recipient_machine_id\\\":\\\"22222222222222222222222222222222\\\",\\\"generation\\\":\\\"42\\\",\\\"writer_key_id\\\":\\\"500e58b85ddf542f82a9c2f7a43114f3\\\",\\\"recipient_key_id\\\":\\\"8b6af7532157f4d4ea9a431349d3a234\\\"}\",\"enc_b64\":\"DkZCjMsurpJESwAayRq6Js8MJJtsLl0T4NOTdW0fxJ5x3JoJwDzxMh7eOrpXhHePJZlSNGv8Y7AjEpnO94z6APeK0Dp6VWmP/Kxd5b8+uhMiS3TXQ9yTwiIa2H+H94AlRw2Umz3Wsu0c4IRVuwq3NsXIbFW3ORFMSkIITJRE+K0Zi1mrx8ZZl+byVyuaSX9CTclvDfPBdsUytIyWIN0T6JPKhLfFLct/IZQR3T7oqDKbIYHiUX4exBFa/g7qfqbc6y+DvlweF/4gzn6sOo6z5xzEPhUpQD1D3EPc3j79MBR4eekLvT8oUM4Vs6WlwkHRedufs6sCZYcOFd4LfJRZnQWLUS2pNO/O89A7nyC/ZHNUWHdUtGSvAYR9l9LXSjtyCN9lPn2WRp+qIif+xEozhSmbmFPJugrWVhbhu9EmZyMc2ie2Aiq1/Fj/+BVwiY7QPQmQsofvz8GQMQ/gtLNE/dWpEkXxN9LbD475lxvozEq6TZLudfuwFig9bpAeBkkFbQBYYadaDhp8Nu36xw0Rdbp1BzQ1nchaIzGIBQIYN0J7OlrddmtnN54QVmFdqOb7WX9aEYSjgnqwQAg84Aufv47ymGqDSGU+SNl4rXT6MA+5s++1c2XLB6Y2R9KvwGLQRLrPIzq+Y12g/b8yCBK0oEwpRLk5Sd2BeoVOkvxW8WkxHuwYbyUNiehhz3kkTEHHLPGg4XLHf1cSQCMrFoZwxqD35xNNt+vAVSsDiPHlhfg2y1tI9n4x6Jw0PjkmzDGx/aMmsjMuGTpejk7QEE1Ccy6WJ0YAk8KfRUWfPft3oyUKSQnpfy0Yqqi/kjKNXMAq00m01aoXsibHjSI80jZWhm35SBeIJTgv4vvQWVRjJlUCxXWaqAGGoA6GOgp4sEwWpi+jhm1XxzvlOkQ6HwW2QzTHCidyQ1H5UFH+BLpBx/8u9oi3r/L3n7PL7Mbfkg2yVS/vzmtoQvUX/cbn4Sv+Q4eGeQChMUB7quW/ZtVyVGNy9L4jlywJf6nPJ8oA3Y9O+7J8Kx8XzsR72BPoZMSdlSbuuT+bB4aHA8Jy1UXsej29pIfLTmNfv9B4QRIkSgWjn7wL7q4tG5cCGNTyatppb/Sq/UM/LbJGJCGyIzpo/QlCSIFVIbfeGbFlc2w961XEBGLRFkAZDtkC71sMiHG5lb/F9pWERPpBHz+55G3vhxdE7vDFmLBJ+1ei60UsurJcFctBrMSgYpBxoIFe4SO80jUdbsS1dkNe6Af50lksmmdEPcuDcWVSqes+MB57awai4vFX9t0qw+qv5HyX8ZaMcg+0VDVLECp6couwi62prmG81tJIBr4sSmijndrpTGPAypnwvFLngOIqlXQFfYWxUtg5aGHbnSF0YvxtOaJwR/pUPp6z1SgVF99uYY6AsWOHixMHqj3ZPVuNXyuxFIxw/iFNqkcfwkKWDEvQghobO3RJ63q1XhiyvNPrB3ihl9SyZAYOMX7gllyTL29hAlmsMQ==\",\"ciphertext_b64\":\"Nal8aN01tBlU19HOzF7ii04nwsfCSF7IgBh4JmwznORKYoxj+jcdJr7jXZ3XA/KiNBQymyu9f0vxNWamQQPY41JL9M1TqL2RH2ja+3CbkOUckyzO0HqxxGdVMHV2LcOPSEZ/w7+CxvWSEwvShe/QkHkjBleEHBow9TJM77IHNmru6DD661tlnHEq92w/sDQlLzrLb7nNw28XKXxppAv8owQgy8CLmS16nS+m9LrnhfBqKulWFBbP9lDrA5mf1YUBSeTsJa47oG5btGkOMGtvB5G9s07iYZlrt0auqBYJ5kwl8ZU3Ojr8Yu1J3Ibw2cIa55cuRZQ+Q6AVGHvlAuGjee5ngeO/GF8g/r8iN5DTnzVrd+TM3lAxl5e7EvFMuW7GxKhl6sEVdlvPuhhKNi7gPXR58sMyQOJwb0elJMMZHo8wafpWskiIrzfVvaXV3BUkZHQ1ywv9zQU6/fvJfDAnEWf/5XWCNyvTQEog4DhuYLk2q5+rVP4aC3xCENe4/71rcIjD7INj7VD0r+c54euVfbHc36zOt3NBV6QHoANJEkz8kK9zFV+1DKdl\"}",
  "signature_b64": "lKIZ7lLRRQYJ5fuTOVoq38y4ObVGq/OKGGFv6CTfpTdfZE8my00dA5y1xqu3T36eeL+8SY1VTgJRWIAj6o/xBQ==",
  "key_id": "a55b9f9f712118bc"
}
```

The list above decrypts to this JSON (shown with whitespace added for readability):

```json
{
  "kind": "list",
  "generation": "42",
  "items": [
    {
      "item_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "owner": "11111111111111111111111111111111",
      "name": {
        "domain": "credential",
        "id": "opaque:example"
      },
      "version": 1,
      "created_at_ms": 1700000000000,
      "value": {
        "kind": "opaque",
        "payload": "ZXhhbXBsZQ==",
        "provider_ids": []
      }
    }
  ],
  "notes": [],
  "for_you": {
    "floor": "0",
    "held": [],
    "deleted": [],
    "notes_done": [],
    "regressed": []
  }
}
```

**Ended, generation `"43"`**, replaces the value at the same hub key. It
decrypts to exactly `{"kind":"ended"}`. It must not be interpreted as a
list with no items.

```json
{
  "v": 1,
  "body": "{\"aad\":\"{\\\"writer_box\\\":\\\"11111111111111111111111111111111\\\",\\\"recipient_box\\\":\\\"22222222222222222222222222222222\\\",\\\"writer_machine_id\\\":\\\"11111111111111111111111111111111\\\",\\\"recipient_machine_id\\\":\\\"22222222222222222222222222222222\\\",\\\"generation\\\":\\\"43\\\",\\\"writer_key_id\\\":\\\"500e58b85ddf542f82a9c2f7a43114f3\\\",\\\"recipient_key_id\\\":\\\"8b6af7532157f4d4ea9a431349d3a234\\\"}\",\"enc_b64\":\"N89O2a/DdXgTOOFDXMmKYdlPqL9hgm2XHJcgteNUaVJwvDMcyb1IpD7Wbj6lgUvM5r7DiMCVM2oxy+lSQkUdS83W5AMXe42TXbHZi6/+akY9TqgdZymX3zI9eCqzSuigt/5YXc+qkXQoeE6UXNiSJJdBZuGbrzJjNMqx/DGLArFHljPuLWsE+EnK8zi95HulgFl5e477sJYVgnGlZArgT1NVZEMQAiczWIDCH6QOP8mUzmQ5pqLxhIT44Z2c9NY0fRKZkDEnaCC/8kKbHok4DGCfvlt77z2xK/8lMz0mMtJu/7UmpUZPsKbBa0aRcBA6IE9kveyB2h+H3Rl2gL6a1bMnXy7WFDepFC1eanNPQWvY+NN8vgUyivoGGCedL0KtK+sy6M9EtZS51243kInmhQZrk43+zS9b4bjyidT+uRJ3x8SEt3+ITJyoppAObFGH9HvzfUwFxOW5tmN7AkKrA98bngAWAoo6/zzb/CJTwaD9c7ZcJaIc48vqDWvUobw0fCDDJNqvt+NZEyRN3iGbxthuDg9hQb6qv60tDAJknlk9R8pZkZiXgiualBWlxFkfe2zflPdCMp9iShZ2cW+vHODxxQFs2F93meUwl2vHj8b8Q1aJDOxOavcX/RUEz6ba2QwpFcwEc2knISm5eoo7UB3Kr204fklcGUcGTyCZU9dzcS0kUtQ9TqzPDRWCdhEWwB6BlJSuHUMhzZuiyJcexK9x5zUUbGEp8eyfu3D0RkT0CP5vxzjUJ5YCm9spuoDG5PgmdXr1l813hYkNjv9TlhrzgV1LHZrng9K3nEDRAKRRLf0gLLUlIiI+z1LYp2Mpaqh1keoEIB1hEspFyKO+Oe8ke/RXC7k8tWyx9yFnhyzuaVEBcfhNUHwH6ghhSAO6f5W79jFl0TwImO7RURXgauszdPTJ34yMBMdQ4NjBnShcgmXW+IFYT5FlJjt9Yl7okpe8eZ9H2wtfY0+JWyA/D1dO2wDi3tUjlywRmrS/dE6hppwN/c61lhL5tbTibc/xeRLiZdl0tXnZVYb8BcHTjzutS5FKma+6O+Jx/eeib/bZZVKq0+qb/pTsOIC0O/b4/REQKfT4sUS7sWgK8oCRm7tz2MZIhx35Z/VsLtTEXUePH7RVxGqXTfrmwZR0qikHTQsfC1j21hexaZS01hQMGV6JcHxgF5EjreUwmbe6BGNBVdbLyk9QaVdyDPES//srReBkuegYyh64WmAurBQj2fLa51vBBvQmKf4FoK8k89CvZ1VT6MEnXmjDDzF9fqxe3byabgfBoWqmdZxKEx3LbmoCM2V5W3SPIbmMMRSNs/+CQlPErttg5fyJAcAQVoyijAJcaITiEogNvW39QB2u0RAb+Gn6YMLElrmIZEP8D0mm0Vse2pAQeJWhdUK/AkSc7B/krBHKGV4nVfFu+wLJjj8qtTscVrTnwX09JS0ezioCZVphstb01tAT3HMQ335BGt/QxsaoKlCxVhP9nho9eQ==\",\"ciphertext_b64\":\"6N4dzo7FB2tC0rrlCk1gSRFgzoJBGG8eLiZ9aV0+vUq9GyNUV1yoa206P7Ts8b4ZBW9frj1Yz3c=\"}",
  "signature_b64": "rLtpM7sDYUlFXbRkYu1yQs4lfM6bb7QCz8RpgUJ0yNqxdUc3zvQDFxVRvF+o/xbUYmaasfzJyS87v5U2bcn4CQ==",
  "key_id": "a55b9f9f712118bc"
}
```

### CKDESK and CKIOS: authorized listings and resolve

Check that a row without `sync_conflict` still decodes, including listings from
older vaults in which no row has it. For a row with a conflict, display the
metadata for both candidates and identify the one marked `in_use`. Don't use
the row's `record_version`, `incarnation`, or the candidate's `owner` as the
candidate id. No candidate contains material or a value digest.

**CKDESK:** example `Response` body for `operator.op` with params
`{"op":"admin.status","v":1}`. Only `opaque:example` has a duplicate.

```json
{
  "result": {
    "status": "ok",
    "credentials_total": 2,
    "active": 2,
    "needs_reauth": 0,
    "retired": 0,
    "corrupt": 0,
    "needs_reauth_ids": [],
    "retired_ids": [],
    "corrupt_ids": [],
    "open_intents": 0,
    "fenced_out": false,
    "credentials": [
      {
        "id": "opaque:example",
        "state": "active",
        "record_version": 3,
        "categories": [],
        "provider_ids": [],
        "plan_tier": null,
        "incarnation": "00000000000000000000000000000001",
        "plan_tier_observed_at_ms": null,
        "plan_tier_since_ms": null,
        "provider": null,
        "sync_conflict": {
          "candidates": [
            {"item_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","owner":"11111111111111111111111111111111","created_at_ms":1700000000000,"in_use":true},
            {"item_id":"cccccccccccccccccccccccccccccccc","owner":"22222222222222222222222222222222","created_at_ms":1700000001000}
          ]
        }
      },
      {
        "id": "opaque:other",
        "state": "active",
        "record_version": 1,
        "categories": [],
        "provider_ids": [],
        "plan_tier": null,
        "incarnation": "00000000000000000000000000000002",
        "plan_tier_observed_at_ms": null,
        "plan_tier_since_ms": null,
        "provider": null
      }
    ],
    "read_grants": []
  }
}
```

**CKDESK and CKIOS:** example `secret.list` response to params `{}` on an
authorized route. Only `example-key` has a duplicate; the ordinary listing
members have the same shape as before.

```json
{
  "result": {
    "secrets": [
      {
        "name": "example-key",
        "kind": "agent_api_key",
        "incarnation": "00000000000000000000000000000003",
        "state": "active",
        "host": "x.test",
        "location": "header:X-Api-Key",
        "grants": [],
        "flow_grants": [],
        "sync_conflict": {
          "candidates": [
            {"item_id":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","owner":"11111111111111111111111111111111","created_at_ms":1700000002000,"in_use":true},
            {"item_id":"ffffffffffffffffffffffffffffffff","owner":"22222222222222222222222222222222","created_at_ms":1700000003000}
          ]
        }
      },
      {
        "name": "other-key",
        "kind": "agent_api_key",
        "incarnation": "00000000000000000000000000000004",
        "state": "active",
        "host": "x.test",
        "location": "header:X-Api-Key",
        "grants": [],
        "flow_grants": []
      }
    ]
  }
}
```

**`sync.resolve` examples:** only the trusted desktop route may send this
mutation. The phone listing sample does not grant resolve access on a phone
route. The following are params for keeping the second credential candidate,
and then a separate example for keeping the second secret candidate:

```json
{"id":"credential:opaque:example","keep":"cccccccccccccccccccccccccccccccc"}
```

```json
{"id":"secret:example-key","keep":"ffffffffffffffffffffffffffffffff"}
```

Successful `Response` body:

```json
{"result":{"status":"resolved"}}
```

`Response` body for a stale or wrong-name candidate. Refresh the listing;
do not retry the same pick automatically. Branch on the code and class, not
on the sample message.

```json
{"result":{"error":{"code":"not_found","class":"permanent","message":"The requested item was not found."}}}
```

Route `Error` body without a `class` field if the carrier is not trusted, even
if the params are malformed:

```json
{"code":"operator_carrier_required","message":"This operation needs the Alfonso desktop app on a route the daemon trusts."}
```

Route `Error` body without a `class` field for malformed params on the trusted
route (for example, a `keep` value with the wrong length):

```json
{"code":"invalid_params","message":"The operation parameters are invalid."}
```
