# Samples from Approvals (Cingulate)

Each folder is a byte-for-byte copy of a sample set in
[Cingulate](https://github.com/cortexkit/cingulate). Its `SHA256SUMS` pins every file,
including the set's own `README.md`, so don't edit anything inside a folder.

| Folder | Origin | SHA-256 of `SHA256SUMS` |
|---|---|---|
| `grant-card-v2.3` | `test-vectors/grant-card-v2.3`, tag `grant-card-v2.3` | `7b29b86b68c436e4c6a830be305535f336c64e710249752406c6ca571b8fcf39` |
| `grant-card-batch-v2` | `test-vectors/grant-card-batch-v2`, tag `grant-card-batch-v2` | `3accae6b2dc099a356a1849cac961c966ad13c1770d12db1107a66fc849a1bca` |
| `flow-install-grants-v2` | `test-vectors/flow-install-grants-v2`, tag `flow-install-grants-v2` | `00e8985baacc6228eeef1ecdf1151d8c3fba11374117771186aaa523f4700030` |
| `secret-rule-port-v1` | `test-vectors/secret-rule-port-v1`, tag `secret-rule-port-v1` | `4fd447fcbff75e9ac42d8dbf44315298dab7101432f5f159d00a81e028b58d8e` |
| `vault-late-answers-v1` | `test-vectors/vault-late-answers-v1`, tag `vault-late-answers-v1` | `fdb65375895d945412c3a3a711ab3624bc5d0c9831aeca17e33d18addf004ead` |
| `consent-app-features-v1` | `test-vectors/consent-app-features-v1`, tag `consent-app-features-v1.1` | `5e32e93fc7b34903858a9ac30141066c8e92c6ad2c4378b0fce4e9b7fdc43393` |
| `secret-sign-in-v1` | `test-vectors/secret-sign-in-v1`, tag `secret-sign-in-v1` | `fcb22081a009aaf963c64827fd0d39547a103b49dec90cbee9a6de5eb7e51eea` |
| `grant-hour-v1` | `test-vectors/grant-hour-v1`, tag `v0.92.0` | `ed236949b7c948897ce0ec26c871ddacc173a178188320494b480265e9ada983` |
| `vault-recovery-transfer-statements-v1` | Supplied recovery transfer statement and answer sample set | `8154dee8611b7374b0818fd35a0108028f3527af43b6524a4187f56a40390872` |
| `vault-recovery-transfer-served-v1` | Cingulate handler recordings with synthetic vaults and signer keys | `b3593f565165b4ee39a8b318479fb2e333dfbfee3db33391c1798f2bb84d5ee1` |
| `vault-recovery-transfer-undo-1229` | Cingulate requester reads from a 0.95.0 → 0.94.0 → 0.95.0 trial | `6991b1b319190b68041e610d77ac33a42c9ad377de90ab375c598df2bef77a13` |

`grant-card-batch-v2` and `flow-install-grants-v2` show a card that a device answered
with one signature for all its permissions. The vault delivers their record containers in
`crates/credentials-core/src/fleet_record_guard/approvals_list_replay_tests.rs` and
answers their `secret.approve` calls in
`crates/credentials-module/tests/support/approvals_list_replay.rs`.
`secret-rule-port-v1` shows cards for saved keys with a port or an IP address.
`crates/credentials-core/src/store_secret_ports_tests.rs` compares their rules with the
vault's own form.
`vault-late-answers-v1` shows cards for saved secrets that no call waits for any more. The
vault replays its calls and Approvals' replies in
`crates/credentials-module/tests/support/access_cingulate_late_answers.rs`.
`consent-app-features-v1` shows what Approvals tells the vault about the person's apps. The
vault reads each recorded reply in `crates/claustrum-daemon/src/secret_switch_preflight_tests.rs`.
`secret-sign-in-v1` shows cards on which a yes to a saved login also covers pressing the
website's sign-in button. The vault compares its own cards with them and replays their answers in
`crates/credentials-core/src/store_fleet_agent_card_sign_in_tests.rs`.
`served-revoke-this-computer.json` is a single recorded reply, not a sample set.
`vault-recovery-transfer-statements-v1` pins the statement and envelope readers,
name cleaning, and device signature verification. It is not a recording of
served cards or proof that any signer is eligible.
`vault-recovery-transfer-served-v1` and `vault-recovery-transfer-undo-1229`
feed the requester-side replays in `crates/credentials-module/tests/support/access_cingulate_recovery_transfer.rs`.
App-side calls and served times are covered by the manifests, not used as vault evidence.
