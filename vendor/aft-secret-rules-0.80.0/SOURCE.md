# Where this copy comes from

`crates/secret-rules` of cortexkit/aft at commit `6047b4075e6ef9919ce59f0ffc225ff7aac85c02`, without its tests and vectors, and with the
version that AFT will publish it under. It is here because the vault needs
`program_place` before AFT 0.80.0 is on crates.io.

Before a release of the vault, remove this folder and its `[patch.crates-io]` line in
`Cargo.toml`, and take the published crate instead.
