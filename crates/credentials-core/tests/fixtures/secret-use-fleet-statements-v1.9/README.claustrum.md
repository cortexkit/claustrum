# Claustrum fixture notes

Source: Approvals (Cingulate), tag `secret-use-fleet-statements-v1.9` (tag object
`50442a6b`), commit `cd974d8`, `SHA256SUMS` SHA-256
`6aedebca41f6bc7d327cd52a10a0a9479ff4be599e7b2a1456a78d5f014a0e78`.
The upstream README, manifest and JSON files are copied byte for byte.

The `agent_id: null` statements are transport fixtures only. Claustrum rejects
an agentless fleet call at `admit_agent_stamp`, before filing a card. The tests
decode those statements and check the recorded answers against the vault's
verifier without asking the vault to produce an agentless statement.
