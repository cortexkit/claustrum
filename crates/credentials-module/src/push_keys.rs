//! The operations around the sender keys for phone alerts.
//!
//! A paired phone reads the secrets it shares with this computer (`push.secrets_read`).
//! Agent Coordination, which sends the alerts, lists its keys, asks for the next one and
//! removes an old one (`push.sender_key*`). Only the reply to the phone holds a secret.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::agent_secret::SecretError;
use credentials_core::federation::ApproverDevice;
use credentials_core::push_key::{lower_hex, sender_number, FINGERPRINT_LEN};
use credentials_core::secret::Secret;
use credentials_core::store::push_keys::{PushKeyRetirement, PushSenderKey, PUSH_SENDER_MODULE};
use credentials_core::store::{AuthEventPrincipal, EncryptedStore, GrantOperation, StoreOpError};
use serde::Serialize;
use serde_json::{json, Value};
use subc_protocol::Principal;

/// Announces every operation in this module, and `phone` in `credential.seal`.
pub(crate) const CAPABILITY: &str = "push-psk/v1";
pub(crate) const SECRETS_READ: &str = "push.secrets_read";
pub(crate) const SENDER_KEYS_READ: &str = "push.sender_keys_read";
pub(crate) const SENDER_KEY_NEXT: &str = "push.sender_key_next";
pub(crate) const SENDER_KEY_RETIRE: &str = "push.sender_key_retire";

pub(crate) fn is_sender_op(method: &str) -> bool {
    matches!(
        method,
        SENDER_KEYS_READ | SENDER_KEY_NEXT | SENDER_KEY_RETIRE
    )
}

/// The sender operations answer the module that sends the alerts and nobody else.
pub(crate) fn admitted(principal: Option<&Principal>) -> bool {
    matches!(principal, Some(Principal::Reserved { module_id }) if module_id == PUSH_SENDER_MODULE)
}

/// The reply of `push.secrets_read`. It isn't a [`Value`], because a `Value` can be
/// printed and isn't scrubbed.
#[derive(Debug, Serialize)]
pub struct PhoneSecrets {
    secrets: Vec<PhoneSecretRow>,
}

#[derive(Debug, Serialize)]
struct PhoneSecretRow {
    key_id: String,
    psk: Secret<String>,
}

/// The phones that something was logged for since the daemon started.
struct LoggedPhones(Mutex<BTreeSet<[u8; FINGERPRINT_LEN]>>);

impl LoggedPhones {
    fn first(&self, phone: [u8; FINGERPRINT_LEN]) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(phone)
    }
}

static SERVED: LoggedPhones = LoggedPhones(Mutex::new(BTreeSet::new()));
static UNKNOWN_SECRET: LoggedPhones = LoggedPhones(Mutex::new(BTreeSet::new()));

/// The alert sender named a secret that this vault can't derive. Roots are made with their
/// keys, so this means that something is wrong, not that a phone is new.
pub(crate) fn log_unknown_secret(phone: [u8; FINGERPRINT_LEN]) {
    if UNKNOWN_SECRET.first(phone) {
        tracing::warn!(target: "push", "the alert sender named a phone's secret that this vault doesn't have");
    }
}

/// The secrets of one paired phone, with the phone taken from its route. The caller has
/// checked that the device is a phone and is paired now.
pub(crate) async fn phone_secrets(
    store: Arc<EncryptedStore>,
    phone: ApproverDevice<'_>,
) -> Result<PhoneSecrets, SecretError> {
    let route_id = phone.route_id();
    let fingerprint: [u8; FINGERPRINT_LEN] =
        lower_hex(phone.fingerprint).ok_or(SecretError::InvalidParams)?;
    let read = move || -> Result<PhoneSecrets, StoreOpError> {
        let secrets = store.push_phone_secrets(&fingerprint)?;
        if !secrets.is_empty() {
            // One row per phone, kept across restarts. Failing to write it must not
            // cost the phone its secrets.
            let _ = store.record_scoped_first_use_by(
                SECRETS_READ,
                AuthEventPrincipal::Phone(&route_id),
                GrantOperation::Read,
            );
        }
        Ok(PhoneSecrets {
            secrets: secrets
                .into_iter()
                .map(|secret| PhoneSecretRow {
                    key_id: secret.key_id,
                    psk: Secret::new(URL_SAFE_NO_PAD.encode(secret.psk.expose())),
                })
                .collect(),
        })
    };
    match tokio::task::spawn_blocking(read).await {
        Ok(Ok(reply)) => {
            if !reply.secrets.is_empty() && SERVED.first(fingerprint) {
                tracing::info!(target: "push", "a phone read its alert secrets for the first time since the vault started");
            }
            Ok(reply)
        }
        _ => Err(SecretError::StoreError),
    }
}

/// Serve one sender operation. `None` means that the parameters are wrong.
pub(crate) fn serve_sender(store: &EncryptedStore, method: &str, params: &Value) -> Option<Value> {
    let object = params.as_object()?;
    let reply = match method {
        SENDER_KEYS_READ if object.is_empty() => store.push_sender_keys().map(|keys| {
            let row = |key: &PushSenderKey| {
                let mut row = public_fields(key);
                row["has_secret"] = json!(key.has_secret());
                row["created_at_ms"] = json!(key.created_at_ms);
                row
            };
            json!({"keys": keys.iter().map(row).collect::<Vec<_>>()})
        }),
        SENDER_KEY_NEXT if object.is_empty() => store.push_sender_key_next().map(|next| {
            let mut reply = public_fields(&next.key);
            reply["created"] = json!(next.created);
            reply
        }),
        SENDER_KEY_RETIRE if object.len() == 1 => {
            let id = object.get("credential_id")?.as_str()?;
            sender_number(id)?;
            store
                .push_sender_key_retire(id)
                .map(|retirement| match retirement {
                    PushKeyRetirement::Retired => json!({"outcome": "retired"}),
                    PushKeyRetirement::Absent => json!({"outcome": "absent"}),
                    PushKeyRetirement::InUse => {
                        json!({"error": {"code": "push_key_in_use", "class": "permanent"}})
                    }
                })
        }
        _ => return None,
    };
    Some(reply.unwrap_or_else(|_| SecretError::StoreError.body()))
}

fn public_fields(key: &PushSenderKey) -> Value {
    let public: String = key.public_key.iter().map(|b| format!("{b:02x}")).collect();
    json!({"credential_id": key.credential_id, "key_id": key.key_id, "public_key": public})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_phone_reading_its_push_secrets_is_logged_once() {
        let served = LoggedPhones(Mutex::new(BTreeSet::new()));
        let calls = [[1; 16], [1; 16], [2; 16], [1; 16]];
        assert_eq!(calls.map(|p| served.first(p)), [true, false, true, false]);
    }

    #[test]
    fn debug_of_the_push_secrets_reply_shows_no_secret() {
        let reply = PhoneSecrets {
            secrets: vec![PhoneSecretRow {
                key_id: "0011223344556677".into(),
                psk: Secret::new("marked-secret".into()),
            }],
        };
        assert!(serde_json::to_string(&reply)
            .unwrap()
            .contains("marked-secret"));
        assert!(!format!("{reply:?}").contains("marked-secret"));
    }
}
