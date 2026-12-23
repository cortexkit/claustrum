# Vault statements and the envelopes that approve them

For anyone who reads the Credential Vault's statements or builds an envelope in
another language. The files are produced by the
[`cingulate-statements`](../../crates/cingulate-statements/README.md) crate,
which Approvals itself uses. Every name, id, key and host is invented; no file
holds a signature.

| File | What it shows |
|---|---|
| `statements.json` | Statements of all 14 versions that the crate reads: `statement_b64url` as a card carries it, `sha256` of the decoded bytes, and the `facts` a page needs. |
| `envelopes.json` | Inputs and the exact envelope for every kind of statement and every duration it offers. |
| `refusals.json` | What must be refused, with the name of the crate's error. |

**Statements.** `facts` uses the names of the crate's public fields. A host
written directly (`{host, path_prefix, location}`) becomes one rule with
`flat: true`; one `origin` becomes a list of one. `asking_member_id: null` in the
facts means that the statement has no such member; only `agent_id` can be `null`
in a statement. No statement allows every host: the widest rule is `*.` before a
domain (`any-host-below-a-domain`), which stands for exactly one more label.

**Envelopes.** `items` are the card's entries and `allowed` the positions that the
person allowed, in the order of the envelope's own items. `device` holds either
the `pairing` or the `approval_key`; the kind follows from the statement, and
giving the wrong one is a refusal. Vault access has no `allowed` and no
`duration`, and its envelope is `ck-vault-access-envelope/v1`. `sha256` is over
the decoded `envelope_b64url`. The samples use a fixed `issued_at_ms`; a real one
must be within 120 seconds of the vault's clock.

**Refusals.** `statements` can't be read at all. `cards` hold statements that
can't stand on one card; `index` is the entry that broke the rule, or `null` for
their number. `envelopes` have readable statements but inputs that no envelope
may be built from. `unknown_version` is not a defect: the app tells the person to
answer on another device.

The rules are in
[consent-phone-v2](../../docs/contracts/consent-phone-v2.md#vault-secret-use-approvals-0120).
`SHA256SUMS` covers the other files. To regenerate everything but this page, run:

```sh
cargo run -p cingulate-vectors --example generate_vault_statements_vectors --locked
```

Append `-- --check` to compare without writing.
