//! Validate token-key fields and mint the JWT defined by a reviewed provider row.

use std::collections::BTreeMap;

use p256::{
    ecdsa::{signature::Signer, Signature, SigningKey},
    pkcs8::DecodePrivateKey as _,
};
use serde_json::json;

use crate::{
    catalog::{TokenKeyJwtFormat, TokenKeyProvider},
    es256,
};

#[cfg(test)]
mod tests;

/// A refusal carries only the catalog's field name, never input or decoder text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKeyError {
    InvalidFields,
    InvalidField(&'static str),
    InvalidTime,
}

pub struct MintedToken {
    pub jwt: String,
    /// Exact decoded JWT payload bytes. The vault hashes these bytes for the mint audit row.
    pub claims_json: Vec<u8>,
    pub expires_at_ms: i64,
}

impl std::fmt::Debug for MintedToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MintedToken")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish_non_exhaustive()
    }
}

/// Check the exact field set and exercise the private key without making a JWT.
pub fn validate_fields(
    provider: &TokenKeyProvider,
    fields: &BTreeMap<String, String>,
) -> Result<(), TokenKeyError> {
    match provider.jwt_format {
        TokenKeyJwtFormat::AppStoreConnectEs256 => {
            let key = AppStoreConnectFields::parse(provider, fields)?.signing_key;
            let _: Signature = key
                .try_sign(b"token-key validation")
                .map_err(|_| TokenKeyError::InvalidField("private_key"))?;
            Ok(())
        }
    }
}

/// Mint from the caller's clock sample and, when narrowed, its validated sorted scope.
pub fn mint(
    provider: &TokenKeyProvider,
    fields: &BTreeMap<String, String>,
    now_ms: i64,
    scope: Option<&[String]>,
) -> Result<MintedToken, TokenKeyError> {
    match provider.jwt_format {
        TokenKeyJwtFormat::AppStoreConnectEs256 => {
            let fields = AppStoreConnectFields::parse(provider, fields)?;
            let iat = now_ms.div_euclid(1000);
            let exp = iat
                .checked_add(provider.lifetime_secs)
                .ok_or(TokenKeyError::InvalidTime)?;
            let expires_at_ms = exp.checked_mul(1000).ok_or(TokenKeyError::InvalidTime)?;
            let header = json!({"alg": "ES256", "kid": fields.key_id, "typ": "JWT"}).to_string();
            let mut claims = json!({
                "iss": fields.issuer_id,
                "iat": iat,
                "exp": exp,
                "aud": provider.audience,
            });
            if let Some(scope) = scope {
                claims["scope"] = json!(scope);
            }
            let claims_json = claims.to_string().into_bytes();
            let jwt = es256::sign_jwt(&fields.signing_key, header.as_bytes(), &claims_json)
                .map_err(|_| TokenKeyError::InvalidField("private_key"))?;
            Ok(MintedToken {
                jwt,
                claims_json,
                expires_at_ms,
            })
        }
    }
}

struct AppStoreConnectFields<'a> {
    issuer_id: &'a str,
    key_id: &'a str,
    signing_key: SigningKey,
}

impl<'a> AppStoreConnectFields<'a> {
    fn parse(
        provider: &TokenKeyProvider,
        fields: &'a BTreeMap<String, String>,
    ) -> Result<Self, TokenKeyError> {
        check_field_set(provider, fields)?;
        let get = |name| {
            fields
                .get(name)
                .map(String::as_str)
                .ok_or(TokenKeyError::InvalidFields)
        };
        let issuer_id = get("issuer_id")?;
        if issuer_id.len() != 36
            || !issuer_id.bytes().enumerate().all(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    byte == b'-'
                } else {
                    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
                }
            })
        {
            return Err(TokenKeyError::InvalidField("issuer_id"));
        }
        let key_id = get("key_id")?;
        if key_id.len() != 10
            || !key_id
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
        {
            return Err(TokenKeyError::InvalidField("key_id"));
        }
        let signing_key = SigningKey::from_pkcs8_pem(get("private_key")?)
            .map_err(|_| TokenKeyError::InvalidField("private_key"))?;
        Ok(Self {
            issuer_id,
            key_id,
            signing_key,
        })
    }
}

fn check_field_set(
    provider: &TokenKeyProvider,
    fields: &BTreeMap<String, String>,
) -> Result<(), TokenKeyError> {
    if fields.len() != provider.fields.len()
        || provider
            .fields
            .iter()
            .any(|field| !fields.contains_key(field.name))
    {
        return Err(TokenKeyError::InvalidFields);
    }
    for field in provider.fields {
        if fields[field.name].len() > field.max_bytes {
            return Err(TokenKeyError::InvalidField(field.name));
        }
    }
    Ok(())
}
