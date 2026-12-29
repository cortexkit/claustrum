//! Head cards with an hour that starts at approval, and how long their answers can arrive.

use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine as _};
use rusqlite::{params, Transaction};
use serde_json::{json, Value};

use crate::agent_secret::{SecretError, SecretScope};
use crate::fleet_record_guard::{
    new_record_id, AgentPermissionDuration, BuiltSecretPermission, FleetRecordGuard,
    SecretPermissionInput,
};

/// THRESHOLD: the most unanswered head cards kept after their question deadline.
pub(super) const ANSWER_ONLY_CARD_LIMIT: i64 = 256;

macro_rules! has_hour {
    ($table:literal) => {
        concat!(
            "json_type(CAST(",
            $table,
            ".request_body AS TEXT), '$.grant.hour') IS NOT NULL"
        )
    };
}
pub(super) use has_hour;

/// Keep sent head questions available for late observation, not for new answers. A feed row
/// or record delivery visits just its own card, so one settlement can free a place before the
/// next record is processed. A sweep or prepare visits all cards.
pub(super) fn observe_deadline(
    tx: &Transaction<'_>,
    now: i64,
    request: Option<&str>,
) -> rusqlite::Result<()> {
    let marked = tx.execute(
        concat!(
            "UPDATE secret_agent_cards AS c SET answer_until_ms = (
                 SELECT MAX(p.deliver_until_ms) + 1 FROM secret_prepared_records p
                  WHERE p.request_id=c.request_id AND p.active=1)
              WHERE c.active=1 AND c.attempts>0 AND c.settled_card_id IS NULL
                AND c.answer_until_ms IS NULL AND c.expires_at_ms<=?1
                AND (?2 IS NULL OR c.request_id=?2) AND ",
            has_hour!("c"),
            " AND EXISTS (SELECT 1 FROM secret_prepared_records p
                           WHERE p.request_id=c.request_id AND p.active=1)"
        ),
        params![now, request],
    )?;
    if marked > 0 {
        tx.execute(
            "UPDATE secret_agent_cards SET active=0 WHERE request_id IN (
                 SELECT request_id FROM secret_agent_cards WHERE active=1
                   AND settled_card_id IS NULL AND answer_until_ms IS NOT NULL
                  ORDER BY expires_at_ms DESC, request_id DESC LIMIT -1 OFFSET ?1)",
            [ANSWER_ONLY_CARD_LIMIT],
        )?;
    }
    // The limit may have closed this very card. Keep its mark even on the closed row so a
    // clock set back cannot make it a candidate for another filing attempt.
    tx.execute(
        "UPDATE secret_agent_cards AS c SET active=0 WHERE c.active=1
           AND c.settled_card_id IS NULL AND c.answer_until_ms IS NOT NULL
           AND (?2 IS NULL OR c.request_id=?2)
           AND (c.answer_until_ms<=?1 OR NOT EXISTS (
                SELECT 1 FROM secret_prepared_records p JOIN secret_agent_card_generations g
                  ON g.computer_id=c.computer_id AND g.agent_id=c.head_agent_id
                 AND g.secret_name=c.secret_name AND g.incarnation=c.incarnation
                 AND g.generation=p.generation
                 WHERE p.request_id=c.request_id AND p.active=1
                   AND p.record_id=json_extract(CAST(c.request_body AS TEXT), '$.grant.hour.from')))",
        params![now, request],
    )?;
    Ok(())
}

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
