# Entorhinal served replies

These are unmodified fixtures from Entorhinal. Each record contains the request
parameters, principal, and recorded handler reply. A successful reply carries
`result`; the top-level `code`, `message`, and `detail` in a refusal record
describe the handler error sent on the request's route, not a success response.

## `agent-github-identity-v1.1`

Commit: `40973b7e3a2490be9274d75f2b8878c7aa635b22`
Source: `test-vectors/agent-github-identity-v1/`

```text
5dec4c5a383c69d76a382d02630cf1bd474766daee76c4259522e873427b29fa  github-identity.json
7b5ce44895fb1a1b4ad0a9717a9253e4dead98f1edb347998297af1e5c9a48c3  vault-writes.json
```

## `agent-identity-reads-v1.4`

Commit: `750217858c1be57e767dd504171754b0908aa1ca`
Source: `test-vectors/agent-identity-reads-v1/`

```text
61bd7dd81ebf1ec1473af3f053ad6d8f3c6a4685a2fcb164f6f5dc1a5b62a7d9  agent-resolve.json
3f607558b51535d350d6d8d0fc082b820423828fdfd65c28040b7743b1a8b9c8  agent-resolve-merged.json
b28ebd11a1a03b214c2f64b8f779c634a9a8d5016773e7a8e2d06b27871db6be  fleet-identity.json
```
