# Synthetic RSA keys for the app approval recorder

`synthetic-signing-key.pkcs8` is a test-only, unencrypted OpenSSL RSA 2048 private
key, with public exponent 65537. `public-key.spki` is its DER public key.
`exponent-three.spki` is a separate, valid DER RSA 2048 public key, generated
with exponent 3 to exercise the vault's rejection of that profile.
Never use these fixtures as real approval credentials.
