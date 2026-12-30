# Credential Vault — Next release

On the first start after this upgrade, the vault pauses shared permissions until it
finishes catching up with Connected Devices. Permissions that apply only to this
computer and the ability to revoke permissions still work.

There are two limits on which removals the vault can hand back during permission recovery:

- `ck auth recover --from-backup` deletes this computer's removal queue. The vault does
  not count removals from the deleted queue or offer them again after the command.
- If an earlier vault version already deleted a request to remove another computer's
  grant, there is nothing left to count or offer again.
