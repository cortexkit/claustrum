# Flow install status samples, v1

These are status replies from the real handlers on a fleet vault:

- `empty`: no request has been filed for this identity.
- `pending`: the saved-key preparation and v2 connection request are filed but unanswered.
- `partial`: the approved connection has a usable bound key; the fleet guard refused a bad signature, so the saved-key preparation is still pending.
- `all-granted`: the guard accepted the saved-key record and the approved connection has a usable bound key.
- `connect-approved-unbound`: the approved connection is pending because no key has been bound to it.
- `connect-bound`: creating and binding a usable key makes the approved connection granted with `bound: true`.
- `connect-bound-key-unavailable`: the bound key needs re-sign-in, so the connection is pending with `bound: true`.
- `connect-bound-key-removed`: removing the bound key ends the connection without clearing `bound: true`.
- `connect-same-provider-distinct-refs`: two connections share a provider, but only the one with the matching reference binds to the new key.
- `ended`: an active preparation is past its delivery deadline and cannot be granted.
- `same-name-different-kinds`: an ended connection request and a granted saved-key record share a name but appear as separate items.
- `request-cleaned-up`: housekeeping removed the ended connection request; the saved-key grant still appears.
- `not-basal`: a direct route gets the uniform `not_found` refusal.

`flow_install_status_samples_are_pinned` compares both `cases.json` and `SHA256SUMS`
byte for byte. To regenerate from the handlers:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum flow_install_status_samples_are_pinned
```
