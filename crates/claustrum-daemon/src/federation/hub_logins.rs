//! Shared wire fields for Auth-mode login snapshots and end markers.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use credentials_core::{
    federation::{
        is_lower_hex_16_bytes, keep_valid_home_person_id, keep_valid_home_resource,
        validate_remote_watch_row, RemoteHomeState, RemoteWatchRow,
    },
    hub_counters::HubGeneration,
    kem,
    plan_detection::DetectedPlan,
    record::RecordIdentity,
    store::{Condition, MovedFromHere, StoreOpError},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LoginAad {
    pub(crate) home: String,
    pub(crate) member: String,
    pub(crate) home_box: String,
    pub(crate) member_box: String,
    pub(crate) generation: HubGeneration,
    pub(crate) sender_key_id: String,
    pub(crate) recipient_key_id: String,
}

/// Only `aad` and what it seals are authenticated, so a member that this build doesn't know
/// proves nothing and is ignored.
#[derive(Deserialize, Serialize)]
pub(crate) struct LoginEnvelope {
    pub(crate) v: u8,
    pub(crate) enc_b64: String,
    pub(crate) ciphertext_b64: String,
    pub(crate) aad: String,
}

pub(crate) fn seal(
    aad: &LoginAad,
    sender_pem: &str,
    recipient_public: &[u8; 32],
    plaintext: &[u8],
) -> Result<Vec<u8>, StoreOpError> {
    let aad =
        serde_json::to_string(aad).map_err(|_| StoreOpError::Encode("hub login AAD".into()))?;
    let (enc, ciphertext) =
        kem::seal_hub_logins(sender_pem, recipient_public, plaintext, aad.as_bytes())
            .map_err(|_| StoreOpError::Encode("hub login seal".into()))?;
    serde_json::to_vec(&LoginEnvelope {
        v: 1,
        enc_b64: STANDARD.encode(enc),
        ciphertext_b64: STANDARD.encode(ciphertext),
        aad,
    })
    .map_err(|_| StoreOpError::Encode("hub login envelope".into()))
}

/// The home may run a newer vault. A snapshot's unknown members are ignored, and a login
/// that can't be read costs only that login. An unknown `kind` is refused.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum LoginBody {
    Snapshot { logins: Vec<LoginRow> },
    Ended(Alone),
}

/// An end removes every copy of the home. One with another member might mean something
/// else, so it is refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Alone {}

impl LoginEnvelope {
    pub(super) fn open(&self, recipient_pem: &str, sender_public: &[u8; 32]) -> Option<LoginBody> {
        let plaintext = kem::open_hub_logins(
            recipient_pem,
            sender_public,
            &STANDARD.decode(&self.enc_b64).ok()?,
            &STANDARD.decode(&self.ciphertext_b64).ok()?,
            self.aad.as_bytes(),
        )
        .ok()?;
        serde_json::from_slice(&plaintext).ok()
    }
}

#[derive(Deserialize)]
pub(super) struct Login {
    credential_id: String,
    state: RemoteHomeState,
    refresh_adapter: Option<String>,
    identity: RecordIdentity,
    categories: Vec<String>,
    provider_ids: Option<Vec<String>>,
    detected_plan: Option<DetectedPlan>,
    home_version: u64,
    #[serde(default, deserialize_with = "present_value")]
    condition: Option<Value>,
    /// Kept as raw JSON so that a value of the wrong type drops only this member and
    /// not the whole list.
    #[serde(default, deserialize_with = "present_value")]
    resource: Option<Value>,
    /// The computers that renewed this login before. Raw for the same reason.
    #[serde(default, deserialize_with = "present_value")]
    moved: Option<Value>,
}

/// A computer that held the login before, on its row in the present home's list. That
/// computer may be started from an old copy of its store and find the login there. The
/// row tells it that the login has gone, so it doesn't renew it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub(super) struct WirePastHome {
    pub(super) from_box: String,
    pub(super) move_id: String,
    /// Which sign-in moved, so that a new one made there under the same id is kept.
    pub(super) sign_in_id: String,
}

/// The computers that held a login before. One entry that this build can't read must not
/// hide the others, so each is decoded alone.
fn past_homes(moved: Option<&Value>) -> Vec<WirePastHome> {
    moved
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| WirePastHome::deserialize(entry).ok())
        .filter(|entry| is_lower_hex_16_bytes(&entry.move_id))
        .collect()
}

/// One login of a snapshot, or only its id if a newer vault wrote something in it that this
/// build can't read, such as an unknown state.
pub(super) enum LoginRow {
    Read(Box<Login>),
    Unread(String),
}

impl<'de> Deserialize<'de> for LoginRow {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let row = Value::deserialize(de)?;
        let id = row["credential_id"]
            .as_str()
            .ok_or_else(|| serde::de::Error::missing_field("credential_id"))?
            .to_owned();
        Ok(serde_json::from_value(row)
            .map_or(Self::Unread(id), |login| Self::Read(Box::new(login))))
    }
}

/// Keep a member that is present as `null` distinct from one that is absent.
fn present_value<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(de).map(Some)
}

fn decode_condition(value: Value) -> Result<Condition, StoreOpError> {
    let malformed = || StoreOpError::Encode("malformed home-watch condition".into());
    let value = value.as_object().ok_or_else(malformed)?;
    Ok(Condition {
        reason: value
            .get("reason")
            .and_then(Value::as_str)
            .ok_or_else(malformed)?
            .to_owned(),
        since_ms: value
            .get("since_ms")
            .and_then(Value::as_u64)
            .ok_or_else(malformed)?,
        action_url: value
            .get("action_url")
            .map(|link| link.as_str().map(str::to_owned).ok_or_else(malformed))
            .transpose()?,
    })
}

#[derive(Clone, Debug)]
pub(super) struct Snapshot {
    pub(super) rows: Vec<RemoteWatchRow>,
    pub(super) retained_ids: Vec<String>,
    /// Applied rows whose server address was unusable and left out. Only ids are kept:
    /// an address can hold a workspace name, so it must not reach a log.
    pub(super) dropped_resources: BTreeSet<String>,
    /// Applied rows whose login left this computer earlier.
    pub(super) moved_from_here: BTreeMap<String, MovedFromHere>,
    /// The boxes of the other computers that held an applied row's login earlier.
    pub(super) earlier_boxes: BTreeMap<String, Vec<String>>,
}

pub(super) fn decode_rows(
    home: &str,
    own_box: &str,
    logins: Vec<LoginRow>,
    mut rejected: impl FnMut(&str, &StoreOpError),
) -> Option<Snapshot> {
    let mut ids = BTreeSet::new();
    let mut rows = Vec::new();
    let mut retained_ids = Vec::new();
    let mut dropped_resources = BTreeSet::new();
    let mut moved_from_here = BTreeMap::new();
    let mut earlier_boxes = BTreeMap::new();
    for login in logins {
        let login = match login {
            LoginRow::Read(login) => *login,
            LoginRow::Unread(id) => {
                if !ids.insert(id.clone()) {
                    return None;
                }
                rejected(&id, &StoreOpError::Encode("unreadable login row".into()));
                retained_ids.push(id);
                continue;
            }
        };
        if login.state == RemoteHomeState::Corrupt || !ids.insert(login.credential_id.clone()) {
            return None;
        }
        let mut row = RemoteWatchRow {
            credential_id: login.credential_id,
            state: login.state,
            refresh_adapter: login.refresh_adapter,
            identity: login.identity,
            categories: login.categories,
            provider_ids: login.provider_ids,
            detected_plan: login.detected_plan,
            home_version: login.home_version,
            condition: None,
            resource: login
                .resource
                .as_ref()
                .and_then(Value::as_str)
                .map(str::to_owned),
        };
        let (own, others): (Vec<_>, Vec<_>) = past_homes(login.moved.as_ref())
            .into_iter()
            .partition(|entry| entry.from_box == own_box);
        keep_valid_home_person_id(&mut row);
        let not_text = login.resource.is_some() && row.resource.is_none();
        let resource_dropped = keep_valid_home_resource(&mut row) || not_text;
        let result = login
            .condition
            .map(decode_condition)
            .transpose()
            .and_then(|condition| {
                row.condition = condition;
                validate_remote_watch_row(home, &row)
            });
        if let Err(error) = result {
            rejected(&row.credential_id, &error);
            retained_ids.push(row.credential_id);
        } else {
            if resource_dropped {
                dropped_resources.insert(row.credential_id.clone());
            }
            if let Some(own) = own.into_iter().next() {
                moved_from_here.insert(
                    row.credential_id.clone(),
                    MovedFromHere {
                        move_id: own.move_id,
                        sign_in_id: own.sign_in_id,
                    },
                );
            }
            if !others.is_empty() {
                let boxes = others.into_iter().map(|entry| entry.from_box).collect();
                earlier_boxes.insert(row.credential_id.clone(), boxes);
            }
            rows.push(row);
        }
    }
    Some(Snapshot {
        rows,
        retained_ids,
        dropped_resources,
        moved_from_here,
        earlier_boxes,
    })
}
