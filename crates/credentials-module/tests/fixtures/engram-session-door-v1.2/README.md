These are synthetic `session.read` replies recorded by Backup and Restore.

- `read-cut-*.json`: `engram-session-door-v1.2`, commit `b4ceeeef46b295ca2ac701d68e0311c486e681c3`, `contract-samples/engram-session-door-v1/`.
- `session-read-restore.json`: `engram-archive-v1.3`, commit `3beabe7d62a162de80338885475be90643446115`, `contract-samples/engram-archive-v1/`.

The vault requests an entire stream from offset zero. The partial-page example
is a valid reply to a different request, not a complete vault item. The archive
example exercises the complete byte range and digest, not a real GitHub App.
