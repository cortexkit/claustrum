# Vendored fixtures: callosum's reply vectors

Copied byte-for-byte from `cortexkit/callosum`, so the vault's decoders for callosum's
replies are tested against the bytes callosum's production code emits. Fixtures written
on this side would only agree with this side's own reading of the format. Never edit
these files: to refresh them, copy the new producer recordings and update the table and
the corresponding test pins. A preview is pinned by digest until its tag is published.

| file | source | tag | commit | sha256 |
|---|---|---|---|---|
| `paired-devices/cases.json` | `test-vectors/paired-devices/cases.json` | `paired-devices-vectors-v1.5` | `e1dd0eb8` | `9bf5afa89ce776252e8a0e7bbadefe83799bda111da97748dce6349414f30901` |
| `paired-devices/README.md` | `test-vectors/paired-devices/README.md` | `paired-devices-vectors-v1.5` | `e1dd0eb8` | `3e1e757f5676ec002ad5ce3cb12356d22da5c581ee7ef73c08928ae8c2743b06` |
| `paired-devices-v2/cases.json` | `test-vectors/paired-devices-v2/cases.json` | `paired-devices-vectors-v2.0` | `d9326506be991ab9514b1b15b47034cf1e6c2d07` | `118d4257915d6bbaa82c496e57f41dd84522f128ac406e2012d5dc14f7964102` |
| `paired-devices-v2/README.md` | `test-vectors/paired-devices-v2/README.md` | `paired-devices-vectors-v2.0` | `d9326506be991ab9514b1b15b47034cf1e6c2d07` | `e05047504fc4d4bdf8c83efbfe617261638621848cc82fd809232f17ef036522` |
| `paired-devices-v2/SHA256SUMS` | `test-vectors/paired-devices-v2/SHA256SUMS` | `paired-devices-vectors-v2.0` | `d9326506be991ab9514b1b15b47034cf1e6c2d07` | `f8bd11a8ee65c2c214c7c8da28313245b040c010e58b2979839c6cd576109097` |
| `paired-devices-v5/cases.json` | `test-vectors/paired-devices-v5/cases.json` | `paired-devices-vectors-v5.0` | `b964c0502a545f62bc3f5f6ad0327f2efc515251` | `e8a3935682e1931db20c1206ff282c9e2b95bdc26e5d03594a5d8cceff3de374` |
| `paired-devices-v5/README.md` | `test-vectors/paired-devices-v5/README.md` | `paired-devices-vectors-v5.0` | `b964c0502a545f62bc3f5f6ad0327f2efc515251` | `fc71886bfa604285ebffc0b5cec515e3d9bf601e32bb8069149ae0e8dd57b39b` |
| `paired-devices-v5/SHA256SUMS` | `test-vectors/paired-devices-v5/SHA256SUMS` | `paired-devices-vectors-v5.0` | `b964c0502a545f62bc3f5f6ad0327f2efc515251` | `f7000d0c00ed5cedecff09f71f5d8925b3987d7c8ef002352d40d2f4d4c11542` |
| `paired-devices-v9/cases.json` | `test-vectors/paired-devices-v9/cases.json` | `paired-devices-vectors-v9.0` | `b096063a05c14e33655f7f45da75da0812f928c8` | `c5fa55def32d8396d3bbec83110cc3e867d5ddb7f62aa69c85755ce6df0a3adf` |
| `paired-devices-v9/README.md` | `test-vectors/paired-devices-v9/README.md` | `paired-devices-vectors-v9.0` | `b096063a05c14e33655f7f45da75da0812f928c8` | `3dfa1bf8213c715cabbe10ede1eb0d1462cbde0dd9d0d1c3ff10c923352d7799` |
| `paired-devices-v9/SHA256SUMS` | `test-vectors/paired-devices-v9/SHA256SUMS` | `paired-devices-vectors-v9.0` | `b096063a05c14e33655f7f45da75da0812f928c8` | `42183d3666be7626adcd8b4c10c922ecfece3768629ed8a1aa7a61611685b2c1` |
| `paired-devices-v12/cases.json` | `test-vectors/paired-devices-v12/cases.json` | preview | — | `5e88cb9a1af730c2c40a94964c16e91d53cb0a5a665c1363b7442766088b289e` |
| `paired-devices-v12/README.md` | `test-vectors/paired-devices-v12/README.md` | preview | — | `9d74bd13cb41de07787a693a6a90bf68962504dfb87f58c0831e9d90dc9b694a` |
| `paired-devices-v12/SHA256SUMS` | `test-vectors/paired-devices-v12/SHA256SUMS` | preview | — | `f6c34edf9816f4488411cb993d5ce38b19fd38a906d011eda81d77df51f57afd` |
| `key-book-removed-v3/cases.json` | `test-vectors/key-book-removed-v3/cases.json` | preview | — | `29517418a98e68eb7b57063f59a8a83285483af57a1d3d210c1d4fa1fbe11c61` |
| `key-book-removed-v3/README.md` | `test-vectors/key-book-removed-v3/README.md` | preview | — | `0855f3623ba3d519b2bf3ac28ab295df398fec516fac8f7c4dbae5813253e90a` |
| `key-book-removed-v3/SHA256SUMS` | `test-vectors/key-book-removed-v3/SHA256SUMS` | preview | — | `e7a769e51f99e4f6863f3b396312081f35b82bfdac07dbd32ec76215cf73424d` |
| `peer-keys-v4/cases.json` | `test-vectors/peer-keys-v4/cases.json` | `peer-keys-vectors-v4.0` (preview) | — | `ca3deafe53ee84449c26f43c66c975020289765ec7bc9ae468d32d73f10c4b8b` |
| `peer-keys-v4/README.md` | `test-vectors/peer-keys-v4/README.md` | `peer-keys-vectors-v4.0` (preview) | — | `7073768fd77230ec7f8a521b26ce2777b72e1097b6d612a1a66eea04c83f2137` |
| `peer-keys-v4/SHA256SUMS` | `test-vectors/peer-keys-v4/SHA256SUMS` | `peer-keys-vectors-v4.0` (preview) | — | `9e919264c8798096ce5f41032af1e65725971a5d69332c03f45ffcbe59bd9a79` |
| `peer-keys-watch-v2/cases.json` | `test-vectors/peer-keys-watch-v2/cases.json` | `peer-keys-watch-vectors-v2.0` (preview) | — | `c8580b5f1395d38fe70d988b9d5ced2d8d4daff6779007d42acea133c25a2fa3` |
| `peer-keys-watch-v2/README.md` | `test-vectors/peer-keys-watch-v2/README.md` | `peer-keys-watch-vectors-v2.0` (preview) | — | `adac5f622e4889fbf750102f3e0a8a579930a789563e5a646fb84372774a8822` |
| `peer-keys-watch-v2/SHA256SUMS` | `test-vectors/peer-keys-watch-v2/SHA256SUMS` | `peer-keys-watch-vectors-v2.0` (preview) | — | `e4bdc64e5662d8f48825da2ba3ff0770f6538007b0eb8b905e7be7cc150d4741` |
| `fed-reexport-watch/local.json` | `test-vectors/fed-reexport-watch-v1/local.json` | `fed-reexport-watch-v1.0` | `1c9d715d` | `d235fcedee29caaf257c984edaa0c4883e19951585acd11a4a8a0991eb19d647` |
| `fed-reexport-watch/README.md` | `test-vectors/fed-reexport-watch-v1/README.md` | `fed-reexport-watch-v1.0` | `1c9d715d` | `322215e1f2c654fae79aed04468cbbe75e1176e5c9b3651da1b80761b0c4435b` |
| `computers-read-v1.5/cases.json` | `test-vectors/computers-read-v1.5/cases.json` | `computers-read-vectors-v1.5` | `a19503528ed50e44affaabe0de18914f764337d0` | `fe96e1c817cdfc19810d56c3eef6b4b1bbe8111641ab441cd25c277347a66cff` |
| `computers-read-v1.5/README.md` | `test-vectors/computers-read-v1.5/README.md` | `computers-read-vectors-v1.5` | `a19503528ed50e44affaabe0de18914f764337d0` | `07ffbd771686bdc54b646e59a2c7feaf434d55ee58ed418f35783a6cfdb47d32` |
| `computers-read-v1.5/SHA256SUMS` | `test-vectors/computers-read-v1.5/SHA256SUMS` | `computers-read-vectors-v1.5` | `a19503528ed50e44affaabe0de18914f764337d0` | `d62ee147672a9f16d4302e8adf3f0ecc496a3a1be0569db921adb078f4ee5b2e` |
| `vault-approval-key/cases.json` | `test-vectors/vault-approval-key-v1/cases.json` | `vault-approval-key-vectors-v1.0` | `beb1b99684ea529022acdbb6f5e25955b03b6ab8` | `4606935e8d2f5cd3f8c976987925fc4b4b1bf2845d285799d039b59f6cb9a2f9` |
| `vault-approval-key/README.md` | `test-vectors/vault-approval-key-v1/README.md` | `vault-approval-key-vectors-v1.0` | `beb1b99684ea529022acdbb6f5e25955b03b6ab8` | `5fd47efd47ca6c2495af4c843429003ce557b0f342062032c08d21ae9f506a7a` |
| `vault-approval-key/SHA256SUMS` | `test-vectors/vault-approval-key-v1/SHA256SUMS` | `vault-approval-key-vectors-v1.0` | `beb1b99684ea529022acdbb6f5e25955b03b6ab8` | `24fd89559d42425e2821a054762e0bb7b3365011c4f7a0af12cefda30487ce29` |

The paired-devices fixture's own static key is `8520f009…4e6a`, and its documented
member id is `fed-computer:300c9c9603b92a4b39ed3958bf924011` (the first 16 bytes of
SHA-256 over the decoded 32-byte key). The peer-keys fixture's transfer key `pub` is
deliberately short (`cc03`): callosum only bounds-checks it, and the vault must refuse
anything but exactly 64 lowercase hex.

The fed-reexport-watch fixture records the frames a local caller receives while it holds
a watch on another computer's module through callosum. Its module id is callosum's
synthetic `fixture-module`, not the vault, so only the ending shapes apply to the
vault's own watch: which endings mean access was withdrawn, and which only mean try again.

The paired-devices-v5 fixture (tag object `b8ee9ecb`) is pinned and replayed in
`src/callosum_fleet/tests.rs`. It covers replies from a Callosum that doesn't
send `attested_by` on phone rows.

The paired-devices-v9 fixture is replayed in the same file. Its phone rows also drive
key registration in `tests/support/phone_key_proofs.rs`.

The vault-approval-key fixture is pinned and replayed in `src/approver_key_tests.rs`.
