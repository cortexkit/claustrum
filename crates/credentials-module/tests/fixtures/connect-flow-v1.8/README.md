# Voice and media access before saving a key

`connect-describe.json` records `connect.describe` on the desktop and phone routes
for the same two providers, before and after the vault changes `media_keys_for_new_keys`
from `automatic` to `ask`. Only ElevenLabs normally belongs to the voice and media
group. Voyage is the comparison.

In `ask`, the ElevenLabs row has `media_choice: true`. Tell the person before a
phone deposit that saving the key won't give voice and media access. This field is
absent from other rows, never `false`. The phone's `key.deposit` receipt still
contains just `id` and `incarnation`.

Regenerate from the repository root:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon --features credentials-core/test-support --lib connect_describe_media_choice_on_both_routes
cd crates/credentials-module/tests/fixtures/connect-flow-v1.8
shasum -a 256 README.md connect-describe.json > SHA256SUMS
```
