use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};

/// Sign a caller-owned JWT header and claims as compact JWS.
pub(crate) fn sign_jwt(
    key: &SigningKey,
    header_json: &[u8],
    claims_json: &[u8],
) -> Result<String, p256::ecdsa::Error> {
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header_json),
        URL_SAFE_NO_PAD.encode(claims_json),
    );
    let signature: Signature = key.try_sign(input.as_bytes())?;
    // ES256 in JWS uses the fixed-width r || s encoding, not ASN.1 DER.
    Ok(format!(
        "{input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    ))
}
