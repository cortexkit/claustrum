# A permission for an hour from the yes (0.92.0)

Cards that ask whether a Fonso may use a saved secret, with "For an hour" as one of the
choices. The hour starts when the person allows it. It is a signed permission like "Until
you revoke it": it covers the Fonso in all its chats on that computer, without its
workers, and other computers see it and can revoke it.

Its record doesn't exist when the card is filed. `grant.hour` names the record's future
id and the lasting permission on the same card that it is built from. The device,
Approvals and the vault each build the same bytes with `hour_grant` from
`cingulate-grant` 0.6.8. Approvals declares `grant-hour/v1` in `capabilities.provides`,
and an app declares the feature `grant-hour`. The rules are in
[A permission for an hour](../../docs/contracts/consent-phone-v2.md#a-permission-for-an-hour-from-the-yes-0920).

| File | What it shows |
|---|---|
| `key-card.json` | The person presses "For an hour" five minutes after the question. |
| `login-card-in-its-last-hour.json` | The same for a saved login that also covers pressing the sign-in button, 23.5 hours after the question. |
| `key-card-other-choices.json` | The other choices of the first card: once, for a day, both lasting permissions and Decline. |
| `app-without-the-feature.json` | An app that doesn't declare `grant-hour` gets the card as it is and can only decline. |
| `time-refusals.json` | The three times that can't be right, on the phone. The card stays open, and `signed_again` is the first or last time that is accepted. |
| `answer-refusals.json` | Answers without a time or signature, with those of another record, and a time on another choice. |
| `filing-refusals.json` | Filings that contradict themselves. An app that gets such a card must only offer Decline. |

The first four files have one entry for each route: `paired-phone`, `paired-desktop` and
`local-desktop`, the app on the vault's own computer. In the first two, each has:

- `file`: the filing.
- `get`: the card as the app gets it.
- `built`: the record and payload that come out of `hour_grant` for this yes. The signature
  is over this record.
- `answer`: the person's yes. `issuedAtMs` is its time, by the computer's clock.
- `the_same_again`: the same bytes two hours later, when the hour is over.
- `another_time`: a second yes with another time, for example from another device.
- `requester_get`: what the vault reads. `grant_container_b64url` has the record, the
  payload and the signature.
- `history`: the answer in the history of answers.

All ids and keys are invented. To regenerate the files and `SHA256SUMS`, run:

```sh
cargo run -p cingulate-vectors --example generate_grant_hour_vectors --locked
```

Append `-- --check` to compare without writing.
