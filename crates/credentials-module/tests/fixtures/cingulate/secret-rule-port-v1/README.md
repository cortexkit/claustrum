# Saved keys for another port or an IP address (0.78.0)

A saved API key may name a port beside `host` and `path_prefix`, and its host may
be an IP address. These samples show such cards, recorded from the real consent
handler. The rules are in
[grant-payload-v2](../../docs/contracts/grant-payload-v2.md#ports-and-ip-addresses-0780).
`catalog.list` advertises them with `secret-rule-port/v1`.

| File | Contents |
|---|---|
| `permission-card.json` | A `grant` card for one secret with four rules: an IPv4 address, an IPv6 address with a port, a name, and a name with a port. |
| `install-card.json` | An automation's install card with two of the vault's statements: one key for a name, one for a name with a port. |
| `refusals.json` | Filings that are refused, each as a permission card and as an install card. Nothing is stored. |

The two card files hold the card for `paired-phone`, `paired-desktop` and
`local-desktop`. Each has:

- `file`: the module's `consent.request`;
- `get`: the card in the app;
- `approve` and `decline`: the app's `answer`, and in `requester_get` what the
  filing module reads afterwards.

Every exchange is `{method, params, reply}`, and `reply` has the handler's answer
under `result` or the refusal under `error`.

## The text for people

An app writes each rule as `<host>[:<port>]<path_prefix>`, with an IPv6 address
always in brackets. It shows every rule, because the port is part of what the
person allows. Compare your own text byte for byte with these:

- `destination_line` in `permission-card.json`:

  ```text
  Sent only to 192.0.2.10, [2001:db8::1]:8443/v1, api.example.com/v1, nas.home.example:8443
  ```

- An install card with statements has no line from Approvals. `rule_texts` in
  `install-card.json` is what `Rule::text` of `cingulate-statements` gives for each
  statement in turn. This member is not part of a reply.

## Refusals

| Case | What is wrong |
|---|---|
| `port-443` | 443 is written. A rule for 443 has no `port`. |
| `port-443-in-a-rule` | The same in the second rule of a list. |
| `port-0`, `port-65536` | The number is not a port. |
| `port-string`, `port-null` | The port is not a number. |
| `rules-in-wrong-order` | 8443 stands before the rule without a port, which counts as 443. |
| `address-in-another-spelling` | An IPv6 address is not in its short form. |
| `port-on-an-origin` | A website sign-in has a port. |

A refused permission card names the member in its message, for example
`rows[0].subject.destination.use.rules[1].port`.

All names, ids and keys are invented. The signing keys are made from fixed numbers
and belong to no device. To regenerate the files and `SHA256SUMS`, run:

```sh
cargo run -p cingulate-vectors --example generate_secret_rule_port_vectors --locked
```

Append `-- --check` to compare without writing.
