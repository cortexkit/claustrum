# Program-only API key puts

`v4.json` and `v4-this-computer-only.json` are compact request bodies (the final
newline is not part of the body). Both carry the synthetic material `sample-token`
in the existing admin put plaintext framing. Neither has a website or a location.

`older-vault-refusal.txt` records the authenticated admin refusal for either body.
The test replays the requests using a test-only copy of the previous put version
admission, not an older vault binary. The previous decoder ignored the unknown
`programs_only` member, but version admission refused the request before any write.
