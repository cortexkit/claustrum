# Desktop sync conflict listings, v1.2

`cases.json` records request and response bodies from the trusted desktop route.
Candidate metadata includes versions but never values.

- `duplicates`: lists a secret and an API key, each with two candidates.
- `resolve`: keeps the second candidate using the listed item id and version pairs.
- `resolved`: lists the names again without `sync_conflict`.
- `stale_resolve`: a third API key candidate arrives after listing; the old resolve is refused without writes, and the next listing shows all three.
- `edited_resolve`: an existing API key candidate is edited in place after listing; the old resolve is refused without writes, and the next listing shows its raised version.

As in v1, the test fixes the key's added date and substitutes fixed secret row
incarnation ids so the recordings can be reproduced.

`SHA256SUMS` pins `cases.json`. Its SHA-256 is
`a6f36b80aca22de83025f5ecea808154688027b6deb71cfa023c042ff64dba4e`.
Regenerate on the build server with:

```sh
CK_EMIT_SYNC_CONFLICT_LISTING_FIXTURES=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum sync_conflict_listing_desktop_routes_emit_v1_2_samples
```

Return `cases.json` and `SHA256SUMS` from the build. With the variable unset,
the same test compares both files byte for byte.
