# Account device approval transcripts

`transcripts.json` contains public synthetic excerpts from the account service's
device approval wire test corpus, released as `device-approval-pair-vectors-v3`
in `cortexkit-cloud`. The full corpus pairs the exact signing bytes with keys,
signatures and reported comparison codes. This fixture keeps only the bytes and
codes the vault needs, with the original file and case index on each entry. The
transcript values are copied unchanged (UTF-8, no line end), and the code
expectations do not come from the vault's decoder.

| Source | SHA-256 of the full source file |
|---|---|
| `pair-actions.json` | `16e6504b4c9fcd4bcd78fd04c486bcda993aebf06ab200106abce3881307fce8` |
| `machine.json` | `04465594a89c96dc5050bc103982bbff7dbdce0005908d039d6b77bc9b6834b2` |
