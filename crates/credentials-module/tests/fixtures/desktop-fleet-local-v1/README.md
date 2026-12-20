# Trusted Desktop approval of local fleet cards

`cases.json` records one vault in fleet secrets mode. The local Desktop route is stamped
`operator_app = alfonso-desktop`, with `secret.desktop_confirm` enabled. The SubC test peer
answers `operator.confirm` on channel 0; it never opens a real prompt. Cases run in this order:

1. `home-desktop-fleet` — Desktop reads `secret.home` and discovers the vault's own confirmation fingerprint.
2. `head-card-filed` — A head's grantless `secret.use` files a `grant` card via `consent.request` on `cingulate`.
3. `declined` — Desktop sends an unsigned `once` commit; the person declines, leaving the card active and no grant.
4. `once-granted` — Desktop retries the same commit, the person confirms, and the next `secret.use` spends the grant.
5. `late-approvals-answer` — The feed's answer for the closed card grants nothing; the card is recorded settled and needs no withdrawal.
6. `closed-without-answer` — Desktop closes a fresh card, and the next pass withdraws it via `consent.withdraw` on `cingulate` because the feed is empty.
7. `session-granted` — Another head scope files a fresh card; Desktop confirms an unsigned `session` commit.
8. `hour-refused` — An unsigned `hour` commit for a fresh card returns `mode_unsupported` without a confirmation request.
9. `worker-card` — A worker files a `secret_use` card and Desktop confirms an unsigned `once` commit.

Producers: `secret_phone::serve_trusted_desktop_with_page` serves `secret.home`;
`secret_use::serve_on_machine` and `store_fleet_agent_cards::prepare` produce the use reply and
the card sent by `access_cingulate_agent_cards::run_pass`. `desktop_confirm::serve` and
`secret_phone::parse_desktop_confirmation` handle the unsigned commit;
`EncryptedStore::secret_approval_tx`, `EncryptedStore::claim_fleet_card` and
`EncryptedStore::settle_local_answer` write the grant and close the card. `access_cingulate::read_feed`
applies the Approvals page; `Cingulate::withdraw` makes the withdrawal call.

`vault_after` comes from SQLite. Grant rows omit the random grant id and show the scope, duration,
expiry and card reference. `active: false` is the local closure; `settled_card_id` is the feed's
claim marker. Only `key_b64url` is omitted from the released reply. The test fixes the clock,
keys and the ids that appear in the recording before the handlers exchange them.

Regenerate with `CK_EMIT_DESKTOP_FLEET_LOCAL_SAMPLES=1 cargo test --locked -p credentials-module --features credentials-core/test-support --bin ck-claustrum desktop_fleet_local_samples_are_pinned`.
Without the variable the same test compares `cases.json` and `SHA256SUMS` byte for byte.
