//! Unsigned lasting choices shared by head-card creation and first-send login rebuilding.

use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Value};

use crate::agent_secret::{SecretError, SecretScope};
use crate::fleet_record_guard::{
    new_record_id, AgentPermissionDuration, BuiltSecretPermission, FleetRecordGuard,
    SecretPermissionInput,
};

pub(super) enum HourChoice<'a> {
    Prepared,
    AtAnswer { reserved: Option<&'a str> },
}

impl<'a> HourChoice<'a> {
    pub(super) fn from_saved_body(body: &'a Value) -> Option<Self> {
        match body["grant"].get("hour") {
            None => Some(Self::Prepared),
            Some(hour) => Some(Self::AtAnswer {
                reserved: Some(hour.get("grant_id")?.as_str()?),
            }),
        }
    }
}

/// What the card of a head asks for. All its lasting choices sign the same action.
pub(super) struct HeadAsks<'a> {
    pub fleet: &'a str,
    pub agent_id: &'a str,
    pub name: &'a str,
    pub scope: &'a SecretScope,
    pub workers: bool,
    pub sign_in: bool,
}

pub(super) struct HeadChoices {
    pub alternatives: Vec<BuiltSecretPermission>,
    hour: Option<Value>,
}

impl HeadChoices {
    pub(super) fn write_to(&self, grant: &mut Value, statement_b64url: &str) {
        grant["local_statement_b64url"] = json!(statement_b64url);
        grant["alternatives"] = self
            .alternatives
            .iter()
            .map(|alternative| {
                json!({
                    "record_b64url": BASE64_URL_SAFE_NO_PAD.encode(&alternative.record_bytes),
                    "payload_b64url": BASE64_URL_SAFE_NO_PAD.encode(&alternative.payload_bytes),
                })
            })
            .collect();
        if let Some(hour) = &self.hour {
            grant["hour"] = hour.clone();
        }
    }
}

impl HeadAsks<'_> {
    pub(super) fn choices(
        &self,
        guard: &FleetRecordGuard,
        now: i64,
        hour: HourChoice<'_>,
    ) -> Result<HeadChoices, SecretError> {
        let input = |duration| SecretPermissionInput::Agent {
            name: self.name,
            agent_id: self.agent_id,
            duration,
            destination: self.scope,
            sign_in: self.sign_in,
        };
        let mut alternatives = Vec::new();
        let prepared = matches!(hour, HourChoice::Prepared);
        if prepared {
            alternatives.push(guard.build_secret_permission(
                self.fleet,
                now,
                vec![],
                input(AgentPermissionDuration::Hour),
            )?);
        }
        for workers in std::iter::once(false).chain(self.workers.then_some(true)) {
            let input = input(AgentPermissionDuration::Permanent { workers });
            alternatives.push(if prepared {
                guard.build_secret_permission(self.fleet, now, vec![], input)?
            } else {
                guard.build_head_card_permanent_permission(self.fleet, now, input)?
            });
        }
        let hour = match hour {
            HourChoice::Prepared => None,
            HourChoice::AtAnswer { reserved } => {
                let id = match reserved {
                    Some(id) => id.to_owned(),
                    None => new_record_id().map_err(|_| SecretError::StoreError)?,
                };
                if alternatives.iter().any(|choice| choice.record_id == id) {
                    return Err(SecretError::StoreError);
                }
                Some(json!({"grant_id": id, "from": alternatives[0].record_id}))
            }
        };
        Ok(HeadChoices { alternatives, hour })
    }
}
