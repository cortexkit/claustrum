# Secret vocabulary v1.1

Vendor `secret-vocabulary.json` and pin its SHA-256 from `SHA256SUMS`. The file
is RFC 8785 canonical JSON, with no trailing newline. Its `kind` is
`secret-vocabulary/v1.1`.

It has the action `use` of [version 1](../secret-vocabulary-v1/README.md), unchanged, and
a second one. A row of a signed permission for a vault secret has exactly one of the two:

| `id` | Label | Effect | What the holder may do |
| --- | --- | --- | --- |
| `use` | Use this secret | `send` | Use the secret at the places its row names. Before the browser presses a website's sign-in button, it asks the person again. |
| `sign_in` | Sign in with this login | `send` | The same, and also press the website's sign-in button without another question. |

`sign_in` is only for a saved login (`subject.destination.kind` is `site_login`) that a Fonso
holds. The vault refuses it on any other row. An automation keeps `use`, because nobody is
there who could be asked.

A permission with `use` never becomes one with `sign_in`: the person who gave it saw a card
that spoke only of using the secret. To change it, remove the permission and allow it again.
Both have the same row key, so they are listed, removed and end in the same way.

The vocabulary itself does not authorize anything.

## Definition digest

The digest is the lowercase hexadecimal SHA-256 of the RFC 8785 encoding of the object
below, with no trailing newline:

```json
{"definition":["browser.sign_in","secret.use"]}
```

The resulting `definition_digest` of `sign_in` is
`18f85fd642e8000935c22e19afc493f765493d0dd3716156e5cb804914ec1630`.
As in version 1, the action ID, label and effect are not part of the digest; the whole-file
checksum covers them.

Publish a new vocabulary version rather than changing the bytes of this one.
