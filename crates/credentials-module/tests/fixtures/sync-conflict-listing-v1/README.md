# Desktop sync conflict listings, v1

`cases.json` records request and response bodies from the trusted desktop
route. The first pair lists a secret and an API key, each with two different
values from two computers. The replies show candidate metadata, never the
values. Both resolves keep the second candidate using the item id from the
corresponding listing. Listing again shows the same names without
`sync_conflict`. To keep the recordings reproducible, the test fixes the key's
added date and substitutes fixed row incarnation ids (which distinguish deleted
and re-created rows of the same name).

`SHA256SUMS` pins `cases.json`. Regenerate on the build server with:

```sh
CK_EMIT_SYNC_CONFLICT_LISTING_FIXTURES=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum sync_conflict_listing_desktop_routes_emit_pinned_samples
```

Return `cases.json` and `SHA256SUMS` from the build. With the variable unset,
the same test compares both files byte for byte.
