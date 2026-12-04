# Development desktop approval vectors v2

The daemon must stamp the route `alfonso-desktop` even for approvals without
a device-key signature. This set keeps v1's agent, flow and manifest transaction
samples byte for byte. It also keeps the switch-off, signature-present and
wrong-fingerprint refusals. The old scoped, reserved and forwarded-route refusals
now use the `operator_carrier_required` route Error; a plain direct route with
the setting on is refused the same way. The published v1 set is unchanged.

Regenerate with `CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p
credentials-module --features test-support --bin ck-claustrum
desktop_dev_route_refusals_write_nothing_and_emit_vectors`. Regular runs compare
every file byte for byte. SHA256SUMS covers this README and all four JSON files.
