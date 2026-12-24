# Replies of Agents and Projects about moves, archives and restores

Replies that Agents and Projects (`entorhinal`) recorded from its own handlers,
copied from `test-vectors/` at commit
`d25120bccb1764f5a54ea81d589ddc4ed46dc1b3`. They are synthetic data.

`replies.json` holds the records that the vault's tests use. `source` names the
file under `test-vectors/` that a record comes from. `record` is the record as it
stands there, including the request and the asking module; only its indentation
differs. Records from `agent-move-v1` keep the reply in `reply_bytes`, the others
in `reply`.

One question can't tell an archive from a forgotten move. `agent.move_status`
answers `unknown_move` for an archive or restore cut even while it runs
(`unknown-move` is the reply for a running archive), and `agent.where` during a
running archive (`where-held-here-during-archive`) looks the same as for a Fonso
that isn't moving at all.
