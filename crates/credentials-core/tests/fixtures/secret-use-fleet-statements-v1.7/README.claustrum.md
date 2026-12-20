# Claustrum fixture notes

Source: Approvals (Cingulate), tag `secret-use-fleet-statements-v1.7`, commit
`d03e62a`, `SHA256SUMS` SHA-256
`273c45ebd787a007e73b3ae5d700499d70a5d3daf10942c8719be5e876e83d71`.
The upstream README, manifest and JSON files are copied byte for byte.

The `agent_id: null` statements are transport fixtures only. Claustrum rejects
an agentless fleet call at `admit_agent_stamp`, before filing a card. The tests
decode those statements and check the recorded answers against the vault's
verifier without asking the vault to produce an agentless statement.
