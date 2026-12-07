use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use p256::{pkcs8::EncodePrivateKey as _, SecretKey};
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};

use super::*;
use crate::catalog::{ProviderCatalog, PROVIDER_CATALOG};

const ISSUER_ID: &str = "11223344-5566-7788-99aa-bbccddeeff00";
const KEY_ID: &str = "A1B2C3D4E5";

fn test_key() -> SecretKey {
    SecretKey::from_slice(&[42; 32]).unwrap()
}

fn fields() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("issuer_id".into(), ISSUER_ID.into()),
        ("key_id".into(), KEY_ID.into()),
        (
            "private_key".into(),
            test_key()
                .to_pkcs8_pem(Default::default())
                .unwrap()
                .to_string(),
        ),
    ])
}

fn provider() -> &'static TokenKeyProvider {
    PROVIDER_CATALOG
        .token_key_provider("appstoreconnect")
        .unwrap()
}

#[test]
fn token_key_jwt_matches_the_profile_and_verifies_independently() {
    let fields = fields();
    let scope = ["GET /v1/apps".to_owned(), "GET /v1/builds".to_owned()];
    let public = SigningKey::from(test_key())
        .verifying_key()
        .to_encoded_point(false);
    let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public.as_bytes());

    for narrowing in [None, Some(scope.as_slice())] {
        let token = mint(provider(), &fields, 1_754_000_000_999, narrowing).unwrap();
        let (input, sig) = token.jwt.rsplit_once('.').expect("compact JWS");
        let (header, claims) = input.split_once('.').expect("header and claims");
        let signature = URL_SAFE_NO_PAD
            .decode(sig)
            .expect("fixed-width JWS signature");
        assert_eq!(signature.len(), 64);
        assert!(verifier.verify(input.as_bytes(), &signature).is_ok());
        // A signature over different claims must not pass the verifier.
        assert!(verifier
            .verify(format!("{input}x").as_bytes(), &signature)
            .is_err());

        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).unwrap()).unwrap();
        assert!(header == json!({"alg": "ES256", "kid": KEY_ID, "typ": "JWT"}));
        let claims_json = URL_SAFE_NO_PAD.decode(claims).unwrap();
        assert!(
            claims_json == token.claims_json,
            "audit bytes must match the JWT payload"
        );
        let claims: serde_json::Value = serde_json::from_slice(&claims_json).unwrap();
        let mut expected = json!({
            "iss": ISSUER_ID,
            "iat": 1_754_000_000,
            "exp": 1_754_001_140,
            "aud": "appstoreconnect-v1",
        });
        if narrowing.is_some() {
            expected["scope"] = json!(["GET /v1/apps", "GET /v1/builds"]);
        }
        assert!(claims == expected, "claims must match the profile exactly");
        assert_eq!(token.expires_at_ms, 1_754_001_140_000);

        let debug = format!("{token:?}");
        assert!(!debug.contains(&token.jwt));
        assert!(!debug.contains(ISSUER_ID));
        assert!(!debug.contains(KEY_ID));
        assert!(!debug.contains("/v1/apps"));
    }
}

#[test]
fn token_key_jwt_uses_the_supplied_catalog_profile() {
    let catalog = ProviderCatalog {
        token_keys: &[TokenKeyProvider {
            audience: "test-audience",
            lifetime_secs: 120,
            ..*provider()
        }],
        ..PROVIDER_CATALOG
    };
    let row = catalog.token_key_provider("appstoreconnect").unwrap();
    let token = mint(row, &fields(), 1999, None).unwrap();
    let claims: serde_json::Value = serde_json::from_slice(&token.claims_json).unwrap();
    assert_eq!(claims["aud"], "test-audience");
    assert_eq!(claims["iat"], 1);
    assert_eq!(claims["exp"], 121);
    assert_eq!(token.expires_at_ms, 121_000);
}

#[test]
fn token_key_fields_are_exact_and_refuse_invalid_values_without_echo() {
    let valid = fields();
    assert_eq!(validate_fields(provider(), &valid), Ok(()));

    let mut values = valid.clone();
    values.remove("key_id");
    assert_eq!(
        validate_fields(provider(), &values),
        Err(TokenKeyError::InvalidFields)
    );
    values.insert("another_field".into(), KEY_ID.into());
    assert_eq!(
        validate_fields(provider(), &values),
        Err(TokenKeyError::InvalidFields)
    );
    values.insert("key_id".into(), KEY_ID.into());
    assert_eq!(
        validate_fields(provider(), &values),
        Err(TokenKeyError::InvalidFields)
    );

    let sec1 = test_key().to_sec1_pem(Default::default()).unwrap();
    for (field, invalid) in [
        ("issuer_id", "11223344-5566-7788-99AA-bbccddeeff00"),
        ("issuer_id", "112233445566-7788-99aa-bbccddeeff-00"),
        ("issuer_id", "11223344-5566-7788-99aa-bbccddeeff000"),
        ("key_id", "A1B2C3D4E"),
        ("key_id", "A1B2C3D4E5F"),
        ("key_id", "a1B2C3D4E5"),
        ("private_key", "not a private key"),
        ("private_key", sec1.as_str()),
    ] {
        let mut values = valid.clone();
        values.insert(field.into(), invalid.into());
        assert_eq!(
            validate_fields(provider(), &values),
            Err(TokenKeyError::InvalidField(field))
        );
    }
}

#[test]
fn token_key_private_key_size_is_checked_before_decoding() {
    let mut values = fields();
    // The limit counts uploaded bytes independently of whether a PEM decoder accepts them.
    values.insert("private_key".into(), "x".repeat(4096));
    assert_eq!(check_field_set(provider(), &values), Ok(()));
    values.get_mut("private_key").unwrap().push('x');
    assert_eq!(
        check_field_set(provider(), &values),
        Err(TokenKeyError::InvalidField("private_key"))
    );
}
