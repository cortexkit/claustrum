# Phone `manage.sync_resolve`: the row after, and after a retry (v1)

These samples show what `connectors.list` returns for one synced key before and
after `manage.sync_resolve` on the real phone route, for the three situations a
phone has to handle. The tag for this set is `manage-resolve-after-v1`. Apps that
resolve a same-name choice on the phone route read it together with
[`manage-phone-v1`](../manage-phone-v1/README.md), which records the request and
reply shapes and every refusal.

The rule these cases illustrate (also stated in
[the wire contract](../../../../../docs/wire-contract-v1.md#phone-changes-manage)):

> After a lost reply, read `connectors.list` again. The choice is made once the row
> has no same-name choice open any more (no `sync_conflict` member): a `sync.items`
> `item_id` that isn't among the request's `candidates` item ids, or is `keep`,
> means the phone's choice is made; an `item_id` of one of the candidates that
> weren't chosen (one of `candidates` other than `keep`) means somebody decided
> differently. Sending the same request again is harmless.

In particular, don't decide by looking for `keep` among `sync.items` alone: only
one of the two ways of keeping leaves `item_id` equal to `keep`.

## What `cases.json` holds

- `list_request`: the `connectors.list` request (`{"method":"connectors.list","params":{}}`)
  sent on the paired production phone route through the daemon's route dispatcher.
- `cases`: three cases in order on one fixture vault, so each case starts where the
  previous one ended. Each holds `name`, `given` (the setup), `row_before` (the
  fixture key's row in `list_request`'s `result.rows` just before the request),
  `request` (`method` and `params`), `reply` (`frame` and `body`), `row_after` (the
  same row just after the reply), and — when the vault asked the phone — `confirm`,
  the one `operator.confirm` request it sent.

What each case shows:

1. `keep_own` (kept: this computer's own version). This computer wrote the key
   first, so `<item_id:own>` is its own owned item at version 1; another computer
   (`aaaa…`) then saved a different value under the same name (`<item_id:peer-a>`),
   so `row_before` has two `sync.items` and a `sync_conflict` with two candidates.
   `keep` is `<item_id:own>`. The vault asks the phone (`confirm`) and, on
   confirmation, replies `{"result":{"status":"resolved"}}`. In `row_after`,
   `sync_conflict` is gone and `sync.items` has one item: **the same `item_id`
   (`<item_id:own>`, which equals `keep`) with `version` raised from 1 to 2**. So
   `<item_id:own>` is found by matching `keep`, not by matching the version sent.
2. `keep_other_computer` (kept: another computer's version). Another computer
   (`bbbb…`) has saved a different value under the same name (`<item_id:peer-b>`),
   so a new choice is open between `<item_id:own>` (version 2) and `<item_id:peer-b>`
   (version 1). This time `keep` is `<item_id:peer-b>`, which this computer does
   not own. The vault asks the phone (`confirm`) and replies
   `{"result":{"status":"resolved"}}`. In `row_after`, `sync_conflict` is gone and
   `sync.items` has one item at **version 1 with a new `item_id`, `<item_id:new>`**,
   which is neither candidate's `item_id` and is not `keep`. The vault wrote the
   kept peer value as an item of its own, retired its old owned item, and wrote
   replacement notes for the peer items, including the one it kept. Treat the
   reply as the one that was lost on the way back to the phone.
3. `retry_after_lost_reply` (the reply was lost and the same request is sent again
   after (b)). The phone did not get (b)'s reply, so it sends the **exact same
   `request`** (same `method`, same `params`) again. This time there is **no
   `confirm` member**: the vault refuses before asking the phone, with a `Response`
   whose result is `{"error":{"code":"not_found","class":"permanent"}}`. It writes
   nothing, and `row_after` is identical to `row_before` and to (b)'s `row_after`:
   still `<item_id:new>` at version 1, still no `sync_conflict`. Reading the list
   tells the phone its earlier choice was made; the `not_found` reply alone must
   not be read as "nothing was kept".

The same after-lost-reply rule applies to desktop `sync.resolve` (see the
[`sync.resolve` section of the contract](../../../../../docs/wire-contract-v1.md)):
its refusals write nothing, and once no choice is open for the sent candidates a
resend is refused without changing the row.

## Synthetic values, placeholders and pins

All values and ids are synthetic. A fresh vault draws row incarnations and its own
sync item ids at random. Each row `incarnation` is recorded as `<incarnation>` (the
incarnation itself does not change across these three requests). Each distinct
sync `item_id` keeps its own stable placeholder everywhere it appears:

- `<item_id:own>`: this computer's own item (candidate in both (a) and (b));
- `<item_id:peer-a>`: the first peer item (`aaaa…` computer), only in (a);
- `<item_id:peer-b>`: the second peer item (`bbbb…` computer), only in (b);
- `<item_id:new>`: the new owned item minted by (b), in (b)'s `row_after` and both
  rows of (c).

No two distinct item ids share a placeholder, and no placeholder equals a real
32-hex item id. To keep `cases.json` byte-identical across runs even though item-id
order follows random hex values before recording, `sync.items` and `candidates`
lists are ordered by the recorded `item_id` (`sync_conflict.candidates` by
`created_at_ms`, then recorded `item_id`); every recorded `candidates` list is
therefore still sorted by `item_id`. Times this computer stamped while building
the fixture (`added_at_ms` and own items' `created_at_ms`) are set to
`1704067200000` (1 Jan 2024); peer items keep the fixture times (`1700000000000`
and `1700000001000`). The `owner` members are Computer Box IDs (`cccc…` for this
computer's box, `aaaa…` and `bbbb…` for the peers). `result.version` of the whole
listing is omitted because only the single row is recorded. No key material,
payload or token appears in any file.

A test compares the samples to fresh phone-route handler and dispatcher output and
checks the `SHA256SUMS` pin; two further tests check the two `item_id` and retry
properties directly against `cases.json`. Regenerate `cases.json` and `SHA256SUMS`
from the handlers, not by hand (`README.md` is hashed into `SHA256SUMS` too):

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon \
  --features credentials-core/test-support --lib \
  manage_phone_resolve_after_samples_are_producer_generated_and_pinned
```
