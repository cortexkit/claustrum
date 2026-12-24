# cortexkit-recovery-file

> [!WARNING]
> **Alpha.** cortexkit-recovery-file is in early development and is not yet released for general use.
> Breaking changes will happen between versions, including changes to its interfaces.
> Pin an exact version if you depend on it.

The recovery key of a CortexKit vault, the 24 words that write it down, and the recovery
file that a passkey opens. The vault uses this crate itself, so an app that uses it can't
disagree with the vault about the format.

You don't need to know the vault to use this crate. All functions take bytes and return
bytes. The crate opens no files, uses no network and has no clock.

## What the file is

The vault is a program on a person's computer that keeps their passwords, API keys and
sign-ins encrypted. If the person loses every computer, a backup of the vault is still
encrypted. The **recovery key**, 32 random bytes, opens it.

The person can keep the recovery key in two ways:

- as **24 words** on paper, or
- in a **recovery file** (`.ckrec`), in which the recovery key is encrypted. A passkey opens
  it. The file alone is useless, so it can lie in a cloud folder.

The passkey opens the file through the WebAuthn PRF extension. The app gives the passkey
32 bytes, the PRF input, and the passkey returns 32 secret bytes, the PRF output. The same
passkey and the same input always give the same output. The file's header says which passkey
and which input to use. The relying party is always `recovery.cortexkit.io`
(`PASSKEY_RP_ID`), so your app must be associated with that domain.

## Making a file: from the card to the saved file

The vault never shows the recovery key to the app that makes the file. It puts a card in the
person's inbox, and the app answers the card. The card carries a **statement**: which
computer asks, for which recovery key, a PRF input, and a one-time public key.

1. **Decode the card.** Give `Statement::decode` the card's statement and the `fed-computer:`
   id of the computer that showed you the card. Take that id from your own connection, never
   from the card. A statement that names another computer is refused, as is everything else
   that can be checked without a clock. Offer only "Decline" then, and also when the time is
   past `expires_at_ms`. Show the person the name of the computer that asks.
2. **Ask the passkey.** Create a passkey for `recovery.cortexkit.io` or let the person choose
   one, with the PRF extension. The PRF input is `statement.evaluated_prf_input()`, never the
   statement's `prf_input_b64url`. The evaluated input is bound to the computer that asks.
   With the raw one, another computer could get the output that opens a file that isn't its own.
3. **Seal the answer.** `seal_answer` encrypts the PRF output so that only this vault can read
   it. It refuses an output that is not 32 bytes or is all zeros, because some authenticators
   answer that way when they have no PRF. Tell the person to choose another passkey then.
4. **Sign the envelope.** `envelope_bytes` returns the bytes to sign, see
   [below](#what-the-app-must-sign). Send the envelope, the signature and the three parts of
   the answer to the vault as `recovery.passkey_seal_phone`.
5. **Check and save the file.** The vault replies with the finished file and a file name.
   Open the file once with the PRF output that you still hold, and compare the key's id with
   the statement. Then save the file where the person wants it, and wipe the PRF output.

```rust
use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD as B64};
use cortexkit_recovery_file::{
    envelope_bytes, recovery_key_id, seal_answer, PasskeyFile, PrfOutput, Statement,
};

/// What your platform's passkey API returns.
struct Assertion {
    credential_id: Vec<u8>,
    prf_output: Vec<u8>,
}

fn answer_card(
    statement_b64url: &str,
    computer: &str,
    device_fingerprint: &str,
    now_ms: u64,
    ask_passkey: impl Fn([u8; 32]) -> Assertion,
    sign: impl Fn(&[u8]) -> Vec<u8>,
    send: impl Fn([(&str, String); 5]) -> Vec<u8>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    // 1. Decode the card.
    let statement = Statement::decode(statement_b64url, computer)?;
    if now_ms >= statement.expires_at_ms {
        return Err("the card has expired".into());
    }
    let statement_bytes = statement.encode()?;

    // 2. Ask the passkey.
    let passkey = ask_passkey(statement.evaluated_prf_input()?);

    // 3. Seal the answer.
    let answer = seal_answer(&statement_bytes, &passkey.credential_id, &passkey.prf_output)?;

    // 4. Sign the envelope, and send it with the answer.
    let envelope = envelope_bytes(&statement_bytes, &answer, device_fingerprint, now_ms)?;
    let signature = sign(&envelope);
    let file = send([
        ("envelope_b64url", B64.encode(&envelope)),
        ("signature_b64url", B64.encode(signature)),
        ("credential_id_b64url", B64.encode(answer.credential_id())),
        ("kem_ciphertext_b64url", B64.encode(answer.kem_ciphertext())),
        ("sealed_prf_b64url", B64.encode(answer.sealed_prf())),
    ]);

    // 5. Check the file before saving it.
    let prf_output = PrfOutput::new(passkey.prf_output.as_slice().try_into()?);
    let key = PasskeyFile::from_bytes(file.clone())?.open(&prf_output)?;
    if recovery_key_id(&key) != statement.recovery_key_id {
        return Err("the file holds another recovery key".into());
    }
    Ok(file)
}
```

If the reply gets lost, send exactly the same request again and the vault returns the same
file. A new answer for the same card is refused.

## Opening a file

1. Read the file. A valid one has at most `PASSKEY_FILE_MAX_BYTES` bytes.
2. `PasskeyFile::from_bytes` checks its layout. This needs no secret.
3. Ask the passkey named by `credential_id()`, with `prf_input()` as the PRF input. Pass these
   bytes unchanged. They are already the evaluated ones, so don't derive them again.
4. `open` gives the `RecoveryKey`. It refuses a wrong PRF output and a changed file in the
   same way.
5. Show the key as words with `encode_words`. `parse_words` reads words that a person typed,
   and checks their checksum.

```rust
use cortexkit_recovery_file::{encode_words, parse_words, PasskeyFile, PrfOutput, RecoveryWords};

fn words_from_file(
    file: Vec<u8>,
    ask_passkey: impl Fn(&[u8], &[u8; 32]) -> PrfOutput,
) -> Result<RecoveryWords, Box<dyn std::error::Error>> {
    let file = PasskeyFile::from_bytes(file)?;
    let prf_output = ask_passkey(file.credential_id(), file.prf_input());
    let words = encode_words(&file.open(&prf_output)?);
    assert!(parse_words(words.expose()).is_ok());
    Ok(words)
}
```

Until `open` succeeds, nothing proves that the header is genuine. That includes `header_id`.

## What the app must sign

Sign the exact bytes that `envelope_bytes` returns with your app's **approval key**: the key
that this device registered with the vault. That is an ECDSA P-256 key whose signature is DER
encoded, over SHA-256 of the bytes. (A desktop app can use RSA-2048 with PKCS #1 v1.5 and
SHA-256 instead.) Don't parse and write the JSON again before signing. This crate never
touches the approval key.

`device_fingerprint` is the 32 lowercase hex characters after `fed-phone:` or `fed-app:` in
the device's route identity. The desktop app on the vault's own computer uses the full
SHA-256 of its public key, 64 characters.

The signature covers the statement, the credential id and the encrypted PRF output through
their hashes. Without a valid signature the vault makes no file.

## What must never be logged or stored

| Value | Why |
|---|---|
| The PRF output | Together with the file, it opens the recovery key. |
| The recovery key and the 24 words | They open the vault's backup. |
| Any copy of the bytes from `expose()` | The crate wipes only its own copy. |

`RecoveryKey`, `RecoveryWords` and `PrfOutput` are wiped when they are dropped, and their
`Debug` output is `<redacted>`. Memory that your platform's passkey API or your user interface
holds is yours to wipe. Keep screenshots, the clipboard and cloud keyboards away from the
words.

The statement, the envelope, the signature, the parts of the `Answer`, the file and the
recovery key id are not secret. The error values never carry any input, so you can log them.

## Samples

`tests/vectors/` holds recorded exchanges and files, with fixed test keys. Use them to test
the parts of your app that this crate doesn't cover. Never import these keys or reuse their
random values.

- `recovery-key-v1`: a recovery key, its words and its id.
- `recovery-passkey-v1`: a recovery file, and files that must be refused.
- `recovery-passkey-phone-v2`: a card answered by a phone, with every refusal.
- `recovery-passkey-phone-v3`: the same card answered on the vault's own computer.
- `recovery-passkey-phone-android-v1`: the same card answered by an Android phone.

They are copies. The originals and the tests that recorded them are in the
[vault's repository](https://github.com/cortexkit/claustrum), as is the
[wire contract](https://github.com/cortexkit/claustrum/blob/master/docs/wire-contract-v1.md)
(§ 19b and § 19d). The READMEs in `tests/vectors/` link to files there.
