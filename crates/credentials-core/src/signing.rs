//! Ed25519 signing performed INSIDE the vault, so the private key never leaves the
//! daemon that holds it.
//!
//! # Why the vault signs rather than serving the key
//!
//! This module serves bytes; that is what a custody module does. The precedent for
//! serving a signing key was APNs, where it was FORCED — the signer is an edge Worker
//! with no route to a daemon that has zero inbound network surface, so the key had to
//! travel. **That constraint does not apply to a signer on this machine holding a
//! route**, and the shape outlived the reason until someone asked what forced it.
//!
//! Signing here buys three things:
//!
//! - **No second-process window.** Serving puts the private key in another process's
//!   memory for the duration of a signing.
//! - **Zero new authority.** A handle that can READ a key is already signing power —
//!   whoever holds the bytes can sign with any Ed25519 library. This exercises the
//!   same privilege without copying the material.
//! - **An approval can be a precondition rather than a correlation.** When the vault
//!   performs the signature it can append the approval and the signature in one
//!   transaction, so "no signature exists without its approval" becomes a property
//!   rather than a convention.
//!
//! # The fence
//!
//! Signing is served ONLY for [`CredentialKind::SigningKey`] records. Without that
//! restriction a capability handle for an API key could produce signatures under it
//! and this module would be a general signing oracle over every stored secret.

use base64::Engine;
use ring::signature::{Ed25519KeyPair, KeyPair};
use zeroize::Zeroizing;

/// Why a signing request was refused. Every variant is fail-closed and carries no
/// key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignError {
    /// The stored payload is not a PKCS#8 Ed25519 private key.
    ///
    /// Names what was FOUND rather than only what was wanted, because a key deposited
    /// in the wrong container is the single most likely cause and a refusal that only
    /// says "bad key" sends an operator to look at the wrong thing. This repo already
    /// paid for that lesson twice: GitHub issues PKCS#1 where the parser wanted
    /// PKCS#8, and Apple issues SEC1 where p256 quoted the OID it EXPECTED rather than
    /// the one it found.
    UnusableKey(String),
    /// The request asked to sign more bytes than the cap allows.
    TooLarge { len: usize, cap: usize },
}

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignError::UnusableKey(what) => write!(f, "unusable signing key: {what}"),
            SignError::TooLarge { len, cap } => {
                write!(f, "payload {len} bytes exceeds the {cap}-byte signing cap")
            }
        }
    }
}

/// Largest payload the vault will sign in one request.
///
/// A signing request is authenticated by a capability handle and costs CPU, so an
/// unbounded size is a cheap way to make the daemon do arbitrary work on the serve
/// path. 1 MiB is far above any manifest this exists for (the initial routing
/// manifest is under 4 KiB) and far below anything that would stall the loop.
pub const MAX_SIGN_PAYLOAD: usize = 1024 * 1024;

pub(crate) const BUS_HUB_TLS_KEY_ID: &str = "signing:bus-hub-tls:1";

pub const BUS_SIGNING_KEY_IDS: [&str; 5] = [
    "signing:bus-leaf:1",
    "signing:bus-hub-operator:1",
    "signing:bus-hub-account:1",
    BUS_HUB_TLS_KEY_ID,
    "signing:bus-federation-account:1",
];

pub const MAX_BUS_LEAF_NONCE_BYTES: usize = 15;
pub const MAX_BUS_JWT_BYTES: usize = 64 * 1024;
pub const TLS_CERTIFICATE_VERIFY_PADDING_BYTES: usize = 64;
pub const MIN_TLS_TRANSCRIPT_HASH_BYTES: usize = 32;
pub const MAX_TLS_TRANSCRIPT_HASH_BYTES: usize = 48;
pub const TLS_SERVER_CERTIFICATE_VERIFY_CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify\0";

#[derive(Clone, Copy)]
pub(crate) enum BusKeyPurpose {
    Leaf,
    Jwt,
    Tls,
}

pub(crate) fn bus_key_purpose(id: &str) -> Option<BusKeyPurpose> {
    if id.starts_with("signing:bus-leaf:") {
        Some(BusKeyPurpose::Leaf)
    } else if id.starts_with("signing:bus-hub-operator:")
        || id.starts_with("signing:bus-hub-account:")
        || id.starts_with("signing:bus-federation-account:")
    {
        Some(BusKeyPurpose::Jwt)
    } else if id.starts_with("signing:bus-hub-tls:") {
        Some(BusKeyPurpose::Tls)
    } else {
        None
    }
}

/// Check the protocol input before any vault-key signature or audit write.
/// Ordinary signing keys can sign arbitrary bytes outside reserved signing domains.
pub fn validate_signing_input(id: &str, payload: &[u8]) -> Result<(), &'static str> {
    if payload.starts_with(b"ck-agent-policy/v1\0") {
        return Err("Fonso policy payloads require the policy signer");
    }
    let base64url = |bytes: &[u8]| {
        !bytes.is_empty()
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    };
    let valid = match bus_key_purpose(id) {
        None => true,
        Some(BusKeyPurpose::Leaf) => {
            payload.len() == MAX_BUS_LEAF_NONCE_BYTES && base64url(payload)
        }
        Some(BusKeyPurpose::Tls) => payload
            .strip_prefix(&[0x20; TLS_CERTIFICATE_VERIFY_PADDING_BYTES])
            .and_then(|rest| rest.strip_prefix(TLS_SERVER_CERTIFICATE_VERIFY_CONTEXT))
            .is_some_and(|hash| {
                matches!(
                    hash.len(),
                    MIN_TLS_TRANSCRIPT_HASH_BYTES | MAX_TLS_TRANSCRIPT_HASH_BYTES
                )
            }),
        Some(BusKeyPurpose::Jwt) => {
            let mut segments = payload.split(|b| *b == b'.');
            let header = segments.next().unwrap_or_default();
            let claims = segments.next().unwrap_or_default();
            payload.len() <= MAX_BUS_JWT_BYTES
                && segments.next().is_none()
                && base64url(header)
                && base64url(claims)
                && base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(claims)
                    .is_ok()
                && base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(header)
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                    .is_some_and(|header| {
                        header.is_object()
                            && header.get("alg").and_then(|v| v.as_str()) == Some("ed25519-nkey")
                            && header.get("typ").and_then(|v| v.as_str()) == Some("JWT")
                    })
        }
    };
    if valid {
        Ok(())
    } else {
        Err("signing input does not match the bus key purpose")
    }
}

/// A signature plus the id of the key that produced it.
#[derive(Debug, Clone)]
pub struct Signature {
    /// Detached Ed25519 signature, base64 (standard alphabet, padded).
    pub signature_b64: String,
    /// First 8 bytes of SHA-256 over the public key, hex.
    ///
    /// DERIVED rather than assigned, so any holder of the public half can recompute
    /// it and check an envelope's claim. A date-based or operator-chosen id cannot be
    /// verified against the key it names.
    pub key_id: String,
}

/// The shareable half of a stored Ed25519 key.
///
/// This deliberately has no private-key field: callers that need verification material
/// must be unable to accidentally select the custody payload while building a response.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicKey {
    /// The 32-byte Ed25519 verification key, lowercase hex.
    pub public_key_hex: String,
    /// First 8 bytes of SHA-256 over `public_key_hex`'s decoded bytes, lowercase hex.
    pub key_id: String,
}

/// Parse a PKCS#8 Ed25519 private key out of PEM armour.
///
/// Accepts the `PRIVATE KEY` armour that PKCS#8 uses. Deliberately does NOT accept
/// `OPENSSH PRIVATE KEY` or bare base64: a wrong-container key must be refused with a
/// message naming what it was, not coerced.
fn parse_pkcs8_pem(pem: &str) -> Result<Ed25519KeyPair, SignError> {
    let trimmed = pem.trim();
    let first_line = trimmed.lines().next().unwrap_or("").trim();
    if !first_line.starts_with("-----BEGIN PRIVATE KEY-----") {
        return Err(SignError::UnusableKey(format!(
            "expected PKCS#8 PEM (-----BEGIN PRIVATE KEY-----), found {}",
            if first_line.starts_with("-----BEGIN") {
                first_line
            } else {
                "no PEM armour"
            }
        )));
    }
    // Reserve before copying private text so growth cannot leave an unscrubbed
    // allocation behind. Decode into guarded storage even on a base64 error.
    let mut body = Zeroizing::new(String::with_capacity(trimmed.len()));
    for line in trimmed.lines().filter(|line| !line.starts_with("-----")) {
        body.push_str(line);
    }
    let mut der = Zeroizing::new(Vec::new());
    base64::engine::general_purpose::STANDARD
        .decode_vec(body.trim(), &mut der)
        .map_err(|e| SignError::UnusableKey(format!("PEM body is not valid base64: {e}")))?;
    // BOTH PKCS#8 VERSIONS, and the difference is not academic.
    //
    // v2 embeds the public key (85 DER bytes) and is what `ring` GENERATES. v1 is the
    // seed alone (48 bytes) and is what `openssl genpkey -algorithm ed25519` EMITS --
    // the command an operator reaches for. `from_pkcs8` accepts only v2, so a key an
    // operator produced by the obvious means would deposit cleanly and fail at first
    // use, hours later, with a decode error and no provider status.
    //
    // Every test key here was generated BY ring, so v1 was never exercised: the input
    // artifact agreed with the parser by construction. THIRD instance of that class in
    // this repo -- GitHub issues PKCS#1 where a parser wanted PKCS#8, Apple issues
    // SEC1 where p256 quoted the OID it expected -- and the first one caught before
    // shipping, by proving against a consumer's fixture instead of one written here.
    //
    // `maybe_unchecked` names the v1 case: with no embedded public key there is
    // nothing to cross-check, which is a property of the format rather than a relaxed
    // check. v2 consistency is still enforced -- pinned by a test that builds a v2 key
    // with a mismatched public half and requires it to be refused.
    Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der).map_err(|_| {
        SignError::UnusableKey(format!(
            "not a PKCS#8 Ed25519 key ({} DER bytes decoded; v1 is 48, v2 is 85)",
            der.len()
        ))
    })
}

/// Return the public material for the Ed25519 key stored as PKCS#8 PEM in `key_pem`.
///
/// Parsing is shared with signing so the public key and `key_id` always come from the
/// same validated key pair. The private bytes exist only inside the parser and are not
/// copied into this result.
pub fn public_key_ed25519(key_pem: &str) -> Result<PublicKey, SignError> {
    let public = ed25519_public_bytes(key_pem)?;
    Ok(PublicKey {
        public_key_hex: hex_lower(&public),
        key_id: key_id_for_public(&public),
    })
}

pub(crate) fn ed25519_public_bytes(key_pem: &str) -> Result<[u8; 32], SignError> {
    let kp = parse_pkcs8_pem(key_pem)?;
    kp.public_key()
        .as_ref()
        .try_into()
        .map_err(|_| SignError::UnusableKey("Ed25519 public key is not 32 bytes".into()))
}

/// Sign `payload` with the Ed25519 key stored as PKCS#8 PEM in `key_pem`.
///
/// The key material exists only for the duration of this call and is dropped on
/// return; nothing here writes it anywhere or includes it in an error.
pub fn sign_ed25519(key_pem: &str, payload: &[u8]) -> Result<Signature, SignError> {
    Ok(prepare_ed25519(key_pem, payload)?.sign())
}

/// A validated key and bounded payload, ready to sign without a fallible step.
/// Callers can commit required audit evidence after preparation and before signing.
pub struct PreparedEd25519Signature<'a> {
    key: Ed25519KeyPair,
    payload: &'a [u8],
    key_id: String,
}

impl PreparedEd25519Signature<'_> {
    pub(crate) fn public_key(&self) -> &[u8] {
        self.key.public_key().as_ref()
    }

    /// Produce the signature only after any caller-required audit write succeeds.
    pub fn sign(self) -> Signature {
        let sig = self.key.sign(self.payload);
        Signature {
            signature_b64: base64::engine::general_purpose::STANDARD.encode(sig.as_ref()),
            key_id: self.key_id,
        }
    }

    pub(crate) fn sign_b64url(self) -> String {
        let sig = self.key.sign(self.payload);
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig.as_ref())
    }
}

/// Validate the payload size and decode the key before any signature audit is written.
pub fn prepare_ed25519<'a>(
    key_pem: &str,
    payload: &'a [u8],
) -> Result<PreparedEd25519Signature<'a>, SignError> {
    prepare_ed25519_with(payload, || parse_pkcs8_pem(key_pem))
}

/// Prepare an Ed25519 signer from a seed derived in memory rather than loaded from a file.
pub(crate) fn prepare_ed25519_from_seed<'a>(
    seed: &crate::secret::Secret<[u8; 32]>,
    payload: &'a [u8],
) -> Result<PreparedEd25519Signature<'a>, SignError> {
    prepare_ed25519_with(payload, || {
        Ed25519KeyPair::from_seed_unchecked(seed.expose())
            .map_err(|_| SignError::UnusableKey("unusable Ed25519 seed".into()))
    })
}

fn prepare_ed25519_with(
    payload: &[u8],
    key_pair: impl FnOnce() -> Result<Ed25519KeyPair, SignError>,
) -> Result<PreparedEd25519Signature<'_>, SignError> {
    if payload.len() > MAX_SIGN_PAYLOAD {
        return Err(SignError::TooLarge {
            len: payload.len(),
            cap: MAX_SIGN_PAYLOAD,
        });
    }
    let kp = key_pair()?;
    let key_id = key_id_for_public(kp.public_key().as_ref());
    Ok(PreparedEd25519Signature {
        key: kp,
        payload,
        key_id,
    })
}

/// Derive the stable, public key identifier used by both signing and publication.
pub fn key_id_for_public(public: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, public);
    hex_lower(&digest.as_ref()[..8])
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn bus_signing_purposes_accept_only_protocol_inputs_at_boundaries() {
        for id in super::BUS_SIGNING_KEY_IDS {
            let (accepted, refused) = crate::test_support::bus_signing_inputs(id);
            for generation in ["1", "2", "future"] {
                let id = format!("{}:{generation}", id.rsplit_once(':').unwrap().0);
                for payload in &accepted {
                    assert!(
                        super::validate_signing_input(&id, payload).is_ok(),
                        "{id}: {} bytes",
                        payload.len()
                    );
                }
                for payload in &refused {
                    assert!(
                        super::validate_signing_input(&id, payload).is_err(),
                        "{id}: {} bytes",
                        payload.len()
                    );
                }
            }
        }
        assert!(super::validate_signing_input("signing:ordinary:1", &[0, 0xff, b'.']).is_ok());
    }

    use super::*;

    #[test]
    fn ed25519_private_temporaries_have_zeroizing_ownership() {
        // Inspect ownership rather than reading freed memory, which would be undefined.
        // Strip whitespace before cutting off this test module: a Windows checkout has
        // CRLF line endings, so a newline-anchored marker would not match and the scan
        // would also read this test's own forbidden strings.
        let whole: String = include_str!("signing.rs").split_whitespace().collect();
        let source = whole.split("#[cfg(test)]modtests").next().unwrap();
        for guarded in [
            "let mut body = Zeroizing::new(String::with_capacity(trimmed.len()));",
            "let mut der = Zeroizing::new(Vec::new());",
            ".decode_vec(body.trim(), &mut der)",
        ] {
            assert!(
                source.contains(&guarded.split_whitespace().collect::<String>()),
                "missing zeroizing ownership: {guarded}"
            );
        }
        assert!(
            !source.contains(".decode(body"),
            "decode errors must also scrub partially decoded bytes"
        );
    }
    use ring::rand::SystemRandom;
    use ring::signature::{UnparsedPublicKey, ED25519};

    mod catalog_vectors {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/ck_catalog_v1/helpers.rs"
        ));
    }

    #[test]
    fn catalog_record_vector_bytes_match_the_pinned_sha256() {
        use sha2::{Digest, Sha256};
        assert_eq!(
            format!("{:x}", Sha256::digest(catalog_vectors::RECORD_JSON)),
            "279ba8405e45141ccf2edaaee2c615b0405061dc0e564b7d11f1d6d9e82b2c2f",
            "the producer's vendored bytes must match VENDORED.md"
        );
    }

    #[test]
    fn catalog_record_vectors_are_signed_byte_for_byte_without_a_vault_prefix() {
        let vectors = catalog_vectors::fixture();
        assert_eq!(vectors["schema"], "ck-catalog-v1/record");
        let pem = catalog_vectors::trusted_key_pem(&vectors);
        let public = public_key_ed25519(&pem).unwrap();
        assert_eq!(
            public.public_key_hex,
            vectors["keys"]["trusted"]["public_key_hex"]
        );
        let valid = vectors["valid"].as_array().unwrap();
        assert_eq!(valid.len(), 2, "exercise the complete published valid set");
        for vector in valid {
            let payload = catalog_vectors::bytes(vector["signing_input_hex"].as_str().unwrap());
            let signature = sign_ed25519(&pem, &payload).unwrap();
            let signature_bytes = base64::engine::general_purpose::STANDARD
                .decode(signature.signature_b64)
                .unwrap();
            assert_eq!(
                signature_bytes,
                catalog_vectors::bytes(vector["signature"].as_str().unwrap()),
                "published signature for {}",
                vector["name"]
            );
            assert_eq!(signature.key_id, public.key_id);
        }
    }

    #[test]
    fn existing_ed25519_key_id_is_byte_identical() {
        let public = hex_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        assert_eq!(key_id_for_public(&public), "21fe31dfa154a261");
    }

    fn a_key() -> (String, Vec<u8>) {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate");
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse");
        let public = kp.public_key().as_ref().to_vec();
        let b64 = base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref());
        let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).expect("ascii"));
            pem.push('\n');
        }
        pem.push_str("-----END PRIVATE KEY-----");
        (pem, public)
    }

    /// The signature must verify under the key's own public half, and the key_id must
    /// be recomputable from that public half alone.
    ///
    /// Both halves matter: a signature nobody can verify is indistinguishable from a
    /// correct one until a consumer tries, and an id a holder cannot recompute cannot
    /// be checked against the key it names -- which is the entire reason it is derived
    /// rather than assigned.
    #[test]
    fn a_signature_verifies_under_the_public_half_and_the_key_id_is_recomputable() {
        let (pem, public) = a_key();
        let sig = sign_ed25519(&pem, b"the exact published bytes").expect("sign");

        let raw = base64::engine::general_purpose::STANDARD
            .decode(&sig.signature_b64)
            .expect("signature is base64");
        UnparsedPublicKey::new(&ED25519, &public)
            .verify(b"the exact published bytes", &raw)
            .expect("the signature must verify under this key's own public half");

        let expect = hex_lower(&ring::digest::digest(&ring::digest::SHA256, &public).as_ref()[..8]);
        assert_eq!(
            sig.key_id, expect,
            "key_id must be derivable from the public key by a holder who has only that"
        );
    }

    /// A signature over one payload must NOT verify over another.
    ///
    /// Guards the arm a refactor can quietly break: signing a constant, a hash of the
    /// payload, or an empty slice all produce a valid-looking signature that passes the
    /// test above.
    #[test]
    fn a_signature_does_not_verify_over_different_bytes() {
        let (pem, public) = a_key();
        let sig = sign_ed25519(&pem, b"manifest version 1").expect("sign");
        let raw = base64::engine::general_purpose::STANDARD
            .decode(&sig.signature_b64)
            .expect("base64");
        assert!(
            UnparsedPublicKey::new(&ED25519, &public)
                .verify(b"manifest version 2", &raw)
                .is_err(),
            "a signature that verifies over bytes it did not cover signs nothing"
        );
    }

    /// PKCS#8 v1 -- the seed-only container `openssl genpkey` emits -- must sign, and
    /// must produce the SAME signature a v1 key is expected to produce.
    ///
    /// Built from a KNOWN SEED rather than generated locally, and that is the whole
    /// point: every other key in this file comes from `ring`, which emits v2 only, so
    /// a locally generated fixture cannot exercise v1 at all. This one uses RFC 8032's
    /// published test vector, so the expected public key is a fact from the standard
    /// rather than whatever this code produced.
    ///
    /// The defect it pins shipped once already in a different container: a parser that
    /// demanded PKCS#8 while GitHub issued PKCS#1, green in every test because the test
    /// keys were generated to match the parser.
    #[test]
    fn a_pkcs8_v1_seed_key_signs_and_matches_its_published_public_half() {
        // RFC 8032 section 7.1 test vector 1.
        let seed = hex_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let expect_public =
            hex_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");

        // PKCS#8 v1 for Ed25519 is a fixed 16-byte prefix followed by the 32-byte seed.
        let mut der = hex_bytes("302e020100300506032b657004220420");
        der.extend_from_slice(&seed);
        assert_eq!(der.len(), 48, "v1 is 48 DER bytes");
        let pem = pem_wrap(&der);

        let sig = sign_ed25519(&pem, b"published bytes").expect(
            "a v1 seed key must sign -- it is what openssl genpkey emits, so refusing \
             it means an operator-generated key dies at first use",
        );

        // The key_id derives from the public half, so matching RFC 8032's published
        // public key proves the parse produced the RIGHT key, not merely A key.
        let expect_id =
            hex_lower(&ring::digest::digest(&ring::digest::SHA256, &expect_public).as_ref()[..8]);
        assert_eq!(
            sig.key_id, expect_id,
            "the parsed key must be RFC 8032's, not something that merely parsed"
        );
    }

    #[test]
    fn a_derived_seed_uses_the_same_signer_as_pkcs8_pem() {
        let seed = crate::secret::Secret::new([0x42; 32]);
        let mut der = Zeroizing::new(hex_bytes("302e020100300506032b657004220420"));
        der.extend_from_slice(seed.expose());
        let pem = Zeroizing::new(pem_wrap(&der));
        let payload = b"same seed, same signer";
        let from_seed = prepare_ed25519_from_seed(&seed, payload).unwrap();
        let from_pem = prepare_ed25519(pem.as_str(), payload).unwrap();
        assert_eq!(from_seed.public_key(), from_pem.public_key());
        assert_eq!(from_seed.sign_b64url(), from_pem.sign_b64url());
    }

    /// A v2 key whose embedded public half disagrees with its private half is REFUSED.
    ///
    /// Guards the cost of accepting v1: `from_pkcs8_maybe_unchecked` is the function
    /// that allows a missing public key, and the danger is that it also stops checking
    /// a PRESENT one. If it did, a tampered v2 key would sign under a public half it
    /// does not own -- so this asserts the consistency check survives the widening.
    #[test]
    fn a_v2_key_with_a_mismatched_public_half_is_still_refused() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate");
        let mut der = pkcs8.as_ref().to_vec();
        // The embedded public key is the trailing 32 bytes of a v2 structure. Flip one
        // bit of it: the private half is untouched, so only consistency can catch this.
        let last = der.len() - 1;
        der[last] ^= 0x01;

        let err = sign_ed25519(&pem_wrap(&der), b"x")
            .expect_err("a v2 key whose public half does not match its private half must refuse");
        assert!(
            matches!(err, SignError::UnusableKey(_)),
            "got {err:?} -- accepting this would let a tampered key sign under a public \
             half it does not own"
        );
    }

    fn hex_bytes(h: &str) -> Vec<u8> {
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn pem_wrap(der: &[u8]) -> String {
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).expect("ascii"));
            pem.push('\n');
        }
        pem.push_str("-----END PRIVATE KEY-----");
        pem
    }

    /// A wrong-container key is refused with a message naming WHAT WAS FOUND.
    #[test]
    fn a_wrong_container_key_is_refused_by_name() {
        let err = sign_ed25519(
            "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----",
            b"x",
        )
        .expect_err("PKCS#1 armour must be refused");
        let msg = err.to_string();
        assert!(
            msg.contains("RSA PRIVATE KEY"),
            "the refusal must name the armour found, got: {msg}"
        );
        let err = sign_ed25519("not a pem at all", b"x").expect_err("garbage must be refused");
        assert!(
            err.to_string().contains("no PEM armour"),
            "a payload with no armour must say so"
        );
    }

    /// The size cap refuses at the boundary rather than signing unbounded work.
    #[test]
    fn the_signing_cap_refuses_one_byte_over_and_accepts_the_cap() {
        let (pem, _) = a_key();
        let at_cap = vec![0u8; MAX_SIGN_PAYLOAD];
        assert!(
            sign_ed25519(&pem, &at_cap).is_ok(),
            "the cap itself must sign"
        );
        let over = vec![0u8; MAX_SIGN_PAYLOAD + 1];
        assert!(
            matches!(sign_ed25519(&pem, &over), Err(SignError::TooLarge { .. })),
            "one byte over the cap must refuse"
        );
    }
}
