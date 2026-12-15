# Served grant card vectors, v2.3

This set retains the cases and conventions of [v2.2](../grant-card-v2.2/).
The legacy v1 filing replayed in the first three cases' old watches now has
`record.issuer` equal to its payload issuer, `plexus`, instead of a machine id.
The generator checks the issuer of every record/payload pair in this corpus.
Earlier corpora remain unchanged.

## Lifetime and delivery

The following four cases form one ordered sequence on one store. The filer is
`reserved:claustrum`, and both issuers are `claustrum`. The card is the v2
`use-one-repository` card with vault digests. The seed clock is
`1800000000000` ms and the delivery deadline is `1800000600000` ms. Every
case records the clock, request and subsequent operator get.

- `lifetime-omitted`: the initial filing omits `expires_in_ms`; the card
  expires at the delivery deadline.
- `refresh-omitted`: after advancing the clock by 1000 ms, the identical
  filing with the same deduplication key keeps the same id and deadline.
- `refresh-past-delivery`: a TTL ending one millisecond past delivery is
  refused; the subsequent get shows the card unchanged.
- `refresh-within-delivery`: a TTL of 300000 ms ends before delivery; the
  same card's expiry becomes the current clock plus that TTL.

```sh
cargo run -q -p cingulate-vectors --example generate_grant_card_v2_vectors --locked
```

Append `-- --check` to compare all v2 grant-card sets without writing.
