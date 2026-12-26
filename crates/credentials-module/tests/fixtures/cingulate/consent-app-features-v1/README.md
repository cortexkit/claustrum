# What the person's apps can show (0.78.0)

What a module hears when it asks with `consent.app_features` whether the person's apps
can show a newer kind of card. Approvals declares `consent-app-features/v1` in
`capabilities.provides`. The rules are in
[Which cards the person's apps can show](../../docs/contracts/consent-requester-v2.md#which-cards-the-persons-apps-can-show-0780).

In every scenario the Credential Vault asks for the features `grant-card` and
`grant-card-alternatives`.

| Story | File | What it shows |
|---|---|---|
| `nobody yet` | `nobody-yet.json` | No app has looked since this version was installed: an empty list. The module goes on with the older kind of card. |
| `Alfonso alone` | `desktop-alone.json` | The app on this computer named both features: `lacks` is empty. |
| `the phone lacks a feature` | `phone-updated.json` | The phone looked last, so it comes first. It didn't name `grant-card-alternatives`, so the module goes on with the older kind of card. Since 0.86.0, `name` says which device it waits for. |
| `after the phone was updated` | `phone-updated.json` | The new version named both. Now every app can show the newer card. |
| `three apps` | `phone-unpaired.json` | Alfonso on this computer, Alfonso on a paired computer, and a phone with an older version. |
| `after the phone was unpaired` | `phone-unpaired.json` | The same question after Connected Devices removed the phone: it's left out. |
| `a wrong parameter` | `refusals.json` | Each is refused with `elicitation_invalid_request`. |
| `not a module on its own route` | `refusals.json` | The app on this computer, a phone, a module that acts in an agent's session, and a program in a terminal are refused with `elicitation_requester_refused`. |
| `Approvals can't open its database` | `refusals.json` | `consent_unavailable`. The module goes on with the older kind of card and asks again later. |

Each file is `{"case": "...", "steps": [...]}`, and every step is one call through the
real handler:

- `story`: the first column above, or `an app reads the open cards`. Several refusals
  share one.
- `route`: who called. `module` is the Credential Vault on its own route, `desktop` the
  app on this computer, `phone` a paired phone, `other_computer` the app on a paired
  computer.
- `clockMs`: the computer's clock at the call.
- `request`: the request envelope `{"method": ..., "params": ...}`.
- `reply`: `{"result": ...}`, or `{"code": ..., "message": ...}` for a refusal.

All ids are invented. To regenerate the files and `SHA256SUMS`, run:

```sh
cargo run -p cingulate-vectors --example generate_consent_app_features_vectors --locked
```

Append `-- --check` to compare without writing.
