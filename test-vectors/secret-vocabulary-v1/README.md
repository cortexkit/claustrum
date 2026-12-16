# Secret vocabulary v1

Vendor `secret-vocabulary.json` and pin its SHA-256 from `SHA256SUMS`. The file
is RFC 8785 canonical JSON, with no trailing newline. Its `kind` is
`secret-vocabulary/v1`.

Approvals uses this vocabulary to populate signed permission cards whose subject
is a vault secret. The phone and Desktop card readers use the same pinned
vocabulary to check the action's digest, label, and effect. The only action is
`use`, labeled **Use this secret**, with effect `send`. The vocabulary does not
authorize secret use or add a vault wire endpoint.

## Definition digest

The digest is the lowercase hexadecimal SHA-256 of the RFC 8785 encoding of
the following object, with no trailing newline:

```json
{"definition":["secret.use"]}
```

The resulting `definition_digest` is
`68830269f3dbeae0fb95c89a3522b703a9dde4cfd673c99db667954f3e4f8bbe`.
This uses the same canonical JSON and SHA-256 as the
[GitHub vocabulary](../github-vocabulary-v1.2/README.md). The operation string is
the complete definition: there are no kind records to resolve and no matcher
version to include. The action ID, label, and effect are not part of the
definition digest; the whole-file checksum covers them.

Publish a new vocabulary version rather than changing the bytes of this one.
