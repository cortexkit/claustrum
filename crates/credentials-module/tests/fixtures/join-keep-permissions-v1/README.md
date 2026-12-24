# One card after a join: keep this computer's permissions (samples v1)

When a computer that ran alone joins another one's group, its lasting permissions stop
counting, because a person signed them for the former group. The vault then files **one**
card, "Keep these permissions?". One yes brings back exactly what counted before. These
samples show that card and what the vault answers before, during and after it, so that an
app or Approvals can build and test against real data.

`samples.json` is recorded by the vault's own request handlers. The computer has:

- two GitHub bots: `example-one-alfonso` of the Fonso `agent_example_one`, in two
  repositories, and `example-two-alfonso` of `agent_example_two`, in one;
- one saved key, `search-key` for `api.search.test/v1`, with three holders:
  `agent_example_one`, `agent_example_two` with its workers, and version 3 of the installed
  automation `flow_web_index`, which may only `GET`.

It leaves the group `0000000000000000000000000000000f` and joins
`0000000000000000000000000000001f`. All names, ids and keys are synthetic.

## What an app has to do

Nothing new. The card is the one that you know from the switch to permissions on all
computers: a grant card with `grant.records`, in which every record has
`decision: "keep_existing"`. The person checks once and the device signs once for all records.

- The first record holds all bots, one row for each repository. Each key has a record of
  its own for each holder.
- Every record names the new group (`fleet_id`) and only this computer (`computers`).
- `dedup_key` names the card. It is also the `proposal_id` that `manifest.propose_bindings`
  answers while the card is open.
- There is no `expires_in_ms`. The card ends at the earliest `deliver_until_ms`, 24 hours
  after its filing. Without an answer the vault files a new card an hour later at the
  earliest, for up to 14 days after the join.
- A card has at most 32 records and 64 rows. If the computer has more permissions, a second
  card comes after the first one has been answered.

## Cases

`case` ends with the person's answer in that run, `allow` or `decline`. The steps before the
answer are the same in both runs and are recorded once. Each step has `caller`, `method`,
`params` and `result` (on the wire, a reply holds it as `{"result": …}`). The two
`answer` steps have `feed_record` instead: one entry of the feed.

| Case | What it shows |
| --- | --- |
| `before-active-allow` | `bot_grants.active` before the join: both bots with their repositories. |
| `adopt-allow` | `fleet.adopt`, which moves the vault to the new group. Its reply doesn't change. |
| `propose-while-records-are-awaited-allow` | `manifest.propose_bindings` right after the join. The new group's records haven't arrived, so there is no card yet: `pending` with `card_id: null`. |
| `filing-allow` | The vault's `consent.request`. The reply is Approvals' and comes from a stand-in. |
| `propose-while-the-card-is-open-allow` | `manifest.propose_bindings` for a bot on the card: `pending` with the ids of this card. The vault files no other card for the bot. |
| `active-while-the-card-is-open-allow` | No bot can write until the yes. |
| `answer-allow`, `answer-decline` | The settled card as the vault reads it in Approvals' `consent.answers`, written by the stand-in. The signed records come separately, over Connected Devices. |
| `after-active-allow`, `after-active-decline` | After the yes, the same bindings as before the join. After the no, none. |
| `after-propose-allow`, `after-propose-decline` | `already_bound` after the yes. After the no, `declined`: the vault remembers it like any other no and files no card for these repositories. |
| `after-permissions-allow`, `after-permissions-decline` | `permissions.list` afterwards. |

After a no, a key is asked for again at its next use. While the card is open, a Fonso on it
that uses the key gets `approval_required` with this card's `dedup_key` as `request_id`, and no
second card.

## Verify or regenerate

The ids are random and the signatures aren't part of the set, so the test compares the form
and every fixed value, not the bytes.

```sh
cargo test --locked -p credentials-module --bin ck-claustrum --features credentials-core/test-support join_keep_permissions_samples_are_pinned
```

Set `CK_EMIT_SECRET_VECTORS=1` for the same command to record `samples.json` again. Then
update the checksum in this folder with `shasum -a 256 samples.json > SHA256SUMS`.
