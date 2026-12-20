use super::*;
use crate::fleet::FleetError;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};

pub(super) const MAGIC: &[u8] = b"ck-claustrum-agent/1\n";
const DOMAIN: &[u8] = b"ck-claustrum-agent-move/v1\0";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    fleet: String,
    epoch: u32,
    cut_id: String,
    agent_id: String,
    credential_id: String,
    app_id: String,
}

impl Binding {
    fn aad(&self) -> Result<Vec<u8>, CapsuleError> {
        let mut aad = DOMAIN.to_vec();
        aad.extend(serde_jcs::to_vec(self).map_err(|_| CapsuleError::Invalid)?);
        Ok(aad)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    binding: Binding,
    nonce: String,
    ciphertext: String,
}

pub(super) enum CapsuleError {
    UnknownFormat,
    Invalid,
    MissingEpoch,
    Unavailable,
}

pub(super) fn seal(
    key: &MasterKey,
    conn: &Connection,
    cut_id: &str,
    app: &App,
) -> Result<Vec<u8>, CapsuleError> {
    let (fleet, epoch, key) = super::super::fleet_store::current_agent_move_epoch(key, conn)
        .map_err(|_| CapsuleError::Unavailable)?;
    let binding = Binding {
        fleet,
        epoch,
        cut_id: cut_id.into(),
        agent_id: app.agent.clone(),
        credential_id: app.record.id.clone(),
        app_id: app.app_id.clone(),
    };
    let bytes = Zeroizing::new(serde_json::to_vec(app).map_err(|_| CapsuleError::Invalid)?);
    let mut nonce = [0; 24];
    getrandom::getrandom(&mut nonce).map_err(|_| CapsuleError::Unavailable)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key).map_err(|_| CapsuleError::Unavailable)?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &bytes,
                aad: &binding.aad()?,
            },
        )
        .map_err(|_| CapsuleError::Unavailable)?;
    let envelope = Envelope {
        binding,
        nonce: URL_SAFE_NO_PAD.encode(nonce),
        ciphertext: URL_SAFE_NO_PAD.encode(ciphertext),
    };
    let mut stream = MAGIC.to_vec();
    stream.extend(serde_jcs::to_vec(&envelope).map_err(|_| CapsuleError::Invalid)?);
    Ok(stream)
}

pub(super) fn open(
    key: &MasterKey,
    conn: &Connection,
    cut_id: &str,
    agent_id: &str,
    stream: &[u8],
) -> Result<App, CapsuleError> {
    let bytes = stream
        .strip_prefix(MAGIC)
        .ok_or(CapsuleError::UnknownFormat)?;
    let envelope: Envelope = serde_json::from_slice(bytes).map_err(|_| CapsuleError::Invalid)?;
    let binding = &envelope.binding;
    if binding.cut_id != cut_id
        || binding.agent_id != agent_id
        || binding.epoch == 0
        || serde_jcs::to_vec(&envelope).map_err(|_| CapsuleError::Invalid)? != bytes
    {
        return Err(CapsuleError::Invalid);
    }
    let nonce: [u8; 24] = URL_SAFE_NO_PAD
        .decode(&envelope.nonce)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(CapsuleError::Invalid)?;
    let ciphertext = URL_SAFE_NO_PAD
        .decode(&envelope.ciphertext)
        .map_err(|_| CapsuleError::Invalid)?;
    let key =
        super::super::fleet_store::held_agent_move_epoch(key, conn, &binding.fleet, binding.epoch)
            .map_err(|error| match error {
                FleetError::EpochUnavailable => CapsuleError::MissingEpoch,
                FleetError::InvalidParams => CapsuleError::Invalid,
                _ => CapsuleError::Unavailable,
            })?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key).map_err(|_| CapsuleError::Unavailable)?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &binding.aad()?,
                },
            )
            .map_err(|_| CapsuleError::Invalid)?,
    );
    let app: App = serde_json::from_slice(&plaintext).map_err(|_| CapsuleError::Invalid)?;
    if app.record.id != binding.credential_id
        || app.app_id != binding.app_id
        || app.agent != binding.agent_id
        || !app.valid()
    {
        return Err(CapsuleError::Invalid);
    }
    Ok(app)
}
