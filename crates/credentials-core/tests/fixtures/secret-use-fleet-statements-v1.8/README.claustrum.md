# Claustrum fixture notes

Source: Approvals (Cingulate), tag `secret-use-fleet-statements-v1.8`, commit
`6894a4c`, `SHA256SUMS` SHA-256
`5770fc10c64b54efdab6ead3985192f1909011601b3f6c35e3d3c2657c9ef49f`.
The upstream README, manifest and JSON files are copied byte for byte.

The `agent_id: null` statements are transport fixtures only. Claustrum rejects
an agentless fleet call at `admit_agent_stamp`, before filing a card. The tests
decode those statements and check the recorded answers against the vault's
verifier without asking the vault to produce an agentless statement.
