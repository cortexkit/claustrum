# Removing a bot's permission to delete comments

The six cases show the Permissions page before and after a removal by direct
call and by a queued event. Each removes both comment actions. Neither changes
the bot's main permission or its permission to start workflows. The vault sends
one removal per action to Connected Devices. The examples replace random IDs
with counters and fix the times that depend on the clock.

`permissions_delete_comments_row_samples_are_pinned` compares both `cases.json`
and `SHA256SUMS` with the vault's replies and outgoing records.
