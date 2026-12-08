# `recovery.derived_key` v1 samples

These are JSON frame bodies, without transport headers or a trailing newline.
`request.json` is sent on an attested `reserved:engram` route with claim `own`
for the success case. `success.json` and the six refusal files are the raw
response bodies from `ck-claustrum`. `derivation.json` pairs the public synthetic
recovery key (`00` through `1f`) and purpose with the values from that reply.
These bytes are not production key material.

Verify the digests with `sha256sum -c SHA256SUMS` from this directory. The
`derived_key_wire_samples_match_the_live_daemon` integration test regenerates
the samples and checks the exact bytes and digests. To replace the samples
intentionally, run the same test with `CK_EMIT_RECOVERY_DERIVED_KEY_FIXTURES=1`
and review every changed file.
