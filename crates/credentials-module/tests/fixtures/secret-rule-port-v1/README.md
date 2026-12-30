# API-key rules with a port or an IP address

A saved API key's rule may name a port beside `host`, and `host` may be an IP address. These
are requests, replies and signed bytes of the vault's own handlers for such keys. The
contract is "Ports and IP addresses in API-key rules" in `docs/wire-contract-v1.md`. A vault
that takes these rules advertises `secret-rule-port/v1`.

All names, addresses, ids and keys are invented. The keys are made from fixed numbers.

## The text for people

Write each rule as `<host>[:<port>]<path_prefix>`, with an IPv6 address in brackets. In data
the brackets never appear, and a missing `port` means 443. Show every rule:

```text
nas.home.example:8443
192.0.2.10
[2001:db8::1]:8443/v1
```

For a row of `secret.list` with `waiting_computers`, and for one with
`unusable_reason: "address_refused"`:

```text
Not on studio yet: CortexKit there needs an update.
This key can't be used: its address isn't allowed any more. Delete it and save it again.
```

`studio` stands for the name of the computer whose member id is in the list.

## The files

Four keys run through the files: `name-and-port`, `ipv4`, `ipv6-and-port` and `mixed`. The
last has six rules, sent out of order. They come back sorted by host, then path, then port,
where a missing port counts as 443: so 80 stands before the rule without a port and 8443
after it.

| File | Contents |
|---|---|
| `put.json` | `admin.secret_put` for each key, and one refused because Approvals doesn't list the capability |
| `deposit.json` | A phone's `secret.deposit` for each key. `keys` and `ephemeral_ikm_hex` are fixed, so a phone can compare its own `enc` and `ciphertext` byte for byte; `aad_hex` is the framed associated data. The last case is refused, because a port stands beside `host` instead of in `rules` |
| `list.json` | `secret.list` on the phone route. `rule_ports: true` says that a deposit with a port or an IP address would be taken now; without the member it would be refused, so don't offer a port. The cases: each form, a vault that would refuse a port, a key that another computer doesn't have yet, and one whose address isn't allowed any more |
| `use.json` | For each key: `secret.use` without a permission, the statement, the phone's approval, the released key, and the refusal for the same address on another port |
| `flow.json` | `secret.request_flow_approval`. The statement shows only the requested host, prefix and methods. Port 443 is implicit; another port is refused. An address can be requested directly even when the key also has other rules |
| `targets.json` | `secret.targets`, for Agent Foundational Toolkit |
| `sync-features.json` | The signed entry on the hub that tells a person's other vaults what this one can read |

A single rule with a port is sent in `rules` and comes back flat, with `port` beside `host`.

A signed permission record with a port is missing. `cingulate-grant` 0.4 refuses to build one;
its next version accepts it. The cards of Approvals for such records are in
`../cingulate/secret-rule-port-v1/`.

Ids and incarnations are random in the vault. The recording replaces them with fixed ones
before it takes a reply.

Record the files again on the build server:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --features test-support --lib secret_rule_port_samples_are_recorded_from_the_real_handlers
```
