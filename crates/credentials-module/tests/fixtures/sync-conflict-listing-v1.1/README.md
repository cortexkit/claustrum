# Desktop sync conflict listings, v1.1

`cases.json` records request and response bodies from the trusted desktop
route. The first pair lists a secret and an API key, each with two different
values from two computers. The replies show candidate metadata, including the
version number for each item, but never its value. Both resolves keep the
second candidate and send the pairs of item id and version from the
corresponding listing, sorted by item id. Listing again shows the same names
without `sync_conflict`.

In `stale_resolve`, a third API key version arrives after the original listing
but before the resolve. The vault refuses with `not_found` / `permanent`
without writing anything. The following listing shows all three candidates.

As in v1, the test fixes the key's added date and substitutes fixed secret row
incarnation ids so the recordings can be reproduced.

`SHA256SUMS` pins `cases.json`. Regenerate on the build server with:

```sh
CK_EMIT_SYNC_CONFLICT_LISTING_FIXTURES=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum sync_conflict_listing_desktop_routes_emit_v1_1_samples
```

Return `cases.json` and `SHA256SUMS` from the build. With the variable unset,
the same test compares both files byte for byte.
