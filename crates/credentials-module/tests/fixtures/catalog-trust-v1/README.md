# Model Catalog trust samples

Replies and trust files from Model Catalog, used to check that the vault stops using
plan claims and prices after the catalog withdraws them.

- `trust/`: copied unchanged from `test-vectors/catalog-trust-v1` in
  [cortexkit/fusiform](https://github.com/cortexkit/fusiform) at
  `fusiform-protocol-v0.110.0`. Its own README describes each case, and its
  `SHA256SUMS` covers the files.
- `plan-prices/`: `plan.prices` replies with plans and claims, supplied by the Model
  Catalog maintainers and not part of that tag. `verified.json` and `recovered.json`
  hold the same data under the ids of `trust/verified-file.json` and
  `trust/recovered-file.json`. `withdrawn.json` is the refusal.
  Their evidence texts are the short ones that Model Catalog publishes since 22 December 2026.
- `empty-plan-prices/`: the same two replies from a catalog that has no claims.
