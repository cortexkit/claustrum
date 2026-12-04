# secret-home-desktop-v1

Samples for `secret.home` on the trusted desktop route: which computer holds
the agent secrets, and which approval envelope the desktop should send
(`desktop_approval`). The contract is `docs/wire-contract-v1.md`, the trusted
desktop `secret.home` section and "Desktop-confirmed answers". The phone's
`secret.home` reply is pinned separately in `../secret-home-v2.json` and has no
`desktop_approval`.

| File | What it is |
|---|---|
| `home.unset.single.json` | One computer, no home recorded: this vault is the home. |
| `home.self.named.json` | This vault is the named home. |
| `home.remote.named.json` | Another computer is the home (`home: false`). |
| `home.confirm.json` | Desktop confirmation is on: `mode: confirm` with this computer's fingerprint. |
| `home.development.json` | Only development approvals are on: `mode: development` with the zero fingerprint. |
| `home.off.json` | Neither is on: `mode: off`, no fingerprint. |
| `home.refused.invalid_params.json` | Refused: params were not an empty object. |
| `home.refused.unplaceable.json` | Refused: the home can't be determined (`remote_setup_incomplete`). |
| `home.refused.unstamped.json` | `operator_carrier_required` route Error: no desktop stamp. |
| `SHA256SUMS` | SHA-256 of the nine JSON files. |

All ten are written by the `secret_home_desktop_*` tests in
`crates/credentials-module/src/secret_home_vectors_tests.rs`, which fail when a
file differs from what the handlers produce. Never edit them by hand;
regenerate with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module --features test-support --bin ck-claustrum secret_home_desktop
```

Tag `secret-home-desktop-v1` holds the first six-file set, from before
`desktop_approval` existed; the three success replies changed when it was added.
