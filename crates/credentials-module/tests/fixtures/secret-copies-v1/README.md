# Saved copies checklist, v1

`cases.jsonl` records response bodies inside the route's `result` envelope. Each
line has a case name and the exact JSON reply. `taken` is a successful
`secret.copies_check`; it has no `reason`. `names` includes both inventories and
a password for a program on Studio. `more` has the first 200 sorted entries. The
other lines cover an empty answer, all three check reasons, and the shared refusal
for a missing, expired or foreign check. Empty and unavailable answers are not an
all-clear.

Compare these cases by running:

```sh
cargo test --locked -p claustrum-daemon --lib copies_samples_pin_reply_bytes
```

Set `CK_EMIT_SECRET_VECTORS=1` for the same test to regenerate the file.
