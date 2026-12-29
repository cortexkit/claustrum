# Program-only API keys

`deposit-aad.json` gives the associated data bytes in hexadecimal. The phone
deposit test uses those bytes to seal the fixture value and sends it through
the vault's phone route. The HPKE info and deposit plaintext remain v1; the
stored sealed body uses v2.

`list.json` is the successful `secret.list` reply after that deposit on a vault
that takes program-only keys. The test substitutes the returned incarnation
for the sample incarnation and compares the entire reply. There is no website,
permission or place in the row.
