# ChatGPT per-person identity, version 1

`samples.json` records real `credential.list_scoped`, `credential.get_scoped` and
`auth.watch_scoped` replies over synthetic ChatGPT OAuth records. Every account,
person, token and incarnation is synthetic; no OpenAI service or real account is used.

The cases show, in order:

- `before_*`: one `chatgpt:openai` sign-in whose access token has only the workspace
  `chatgpt_account_id`. The list and get replies omit `person_id` entirely.
- `established_*`: the same credential and incarnation after its token carries
  `chatgpt_user_id`, equal `user_id`, and the matching `chatgpt_account_user_id`.
- `workspace_seats_*`: the original sign-in and `chatgpt:openai:second-seat` in one
  workspace. Their `account_id` is identical and their `person_id` values differ.
- `relogin_*`: a replacement login moves the original credential to another seat.
  Its `record_version` advances from 2 to 3 while `incarnation` stays fixed.
- `shared_copies_*`: a second vault holding two shared login copies, logins whose home
  is another computer, stored from that home's shared-login list. The home of
  `chatgpt:openai:shared-copy` sent `person_id`, so its row carries it beside the
  workspace `account_id`; the home of `chatgpt:openai:shared-copy-unknown` sent none,
  so its row omits `person_id`.

Each case includes the parsed reply and the exact response bytes as base64url and
SHA-256. Only the process-local watch epoch is normalized to zero before encoding.
Watch notices carry only the scoped view digest, not identity rows; their
view changes when the projected `person_id` changes. `ck auth list --json` has no
identity members, so its rows are unchanged and are not duplicated here.

Regenerate and pin the recording with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module \
  --features test-support --bin ck-claustrum chatgpt_person_identity_v1_samples
```

Without the flag, the producer test compares `samples.json`, this README and
`SHA256SUMS` byte for byte. Both vault clients replay these replies in their decoder
contract tests.
