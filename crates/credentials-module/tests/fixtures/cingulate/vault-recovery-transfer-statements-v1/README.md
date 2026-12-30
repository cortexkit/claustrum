# Recovery transfer statements and answers

These samples are for apps that show an approval to give a backup recovery key
to another computer. All names, ids and keys are invented. The keys are for
testing only.

- `statements.json` gives the original canonical statement bytes as unpadded
  base64url, their SHA-256 digests, and the fields an app reads. Show the two signed
  names with `sender_display_id` and `receiver_display_id`. If the last eight
  characters match, show both full fingerprints instead. Names are not identities.
- `envelopes.json` gives one signed allow answer from a phone, with its route
  fingerprint, and one from the sending computer, with the SHA-256 of its public
  approval key. `statement` names the corresponding case in `statements.json`.
  The public keys are uncompressed P-256 SEC1 points. The signatures are ASN.1
  DER-encoded ECDSA with SHA-256, over the exact bytes in `envelope_b64url`. Public
  keys and signatures are also stored as unpadded base64url.
- `refusals.json` gives statements and envelopes a reader must reject, with the
  error name reported by the Rust reader. Some rejected inputs contain spaces,
  duplicate members or floats; decode the base64url without rewriting the JSON.
- `names.json` shows how to prepare a display name before writing a statement.
  `null` means nothing remains. A reader rejects an invalid signed name instead
  of cleaning it.

An envelope is not proof of approval on its own. Check the signature against the
registered key, check the device that actually answered, and check the sending
computer's time. The envelope's issue time can equal the statement's issue time
but must be strictly before its expiry.
