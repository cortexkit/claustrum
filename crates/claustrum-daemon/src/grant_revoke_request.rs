use credentials_core::store::grant_revoke::{GrantRevokeRequest, ReviewedGrantRevoke};
use serde::{Deserialize, Deserializer};

#[derive(Deserialize)]
pub(super) struct Request {
    pub(super) revoke_id: String,
    module: String,
    grant_id: String,
    #[serde(default, deserialize_with = "present")]
    granted_at_ms: Option<i64>,
    requested_at_ms: i64,
    #[serde(default, deserialize_with = "present")]
    check: Option<Check>,
    #[serde(default, deserialize_with = "present")]
    fleet: Option<Fleet>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Check {
    Device,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Scope {
    AllComputers,
}

#[derive(Deserialize)]
struct Fleet {
    #[serde(rename = "scope")]
    _scope: Scope,
    grant_id: String,
    row_key: String,
}

// Optional means absent, not null. A null fleet must never become a local revoke.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    value: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(value).map(Some)
}

fn valid_revoke_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.is_ascii()
}

pub(super) fn diagnostic_id(bytes: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct IdOnly {
        revoke_id: String,
    }
    let id = serde_json::from_slice::<IdOnly>(bytes).ok()?.revoke_id;
    valid_revoke_id(&id).then_some(id)
}

impl Request {
    pub(super) fn parse(bytes: &[u8]) -> Option<Self> {
        let value: Self = serde_json::from_slice(bytes).ok()?;
        if !valid_revoke_id(&value.revoke_id)
            || value.module.is_empty()
            || value.grant_id.is_empty()
        {
            return None;
        }
        if let Some(fleet) = &value.fleet {
            if fleet.row_key.is_empty()
                || fleet.grant_id.len() != 32
                || !fleet
                    .grant_id
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return None;
            }
        }
        Some(value)
    }

    pub(super) fn for_account<'a>(&'a self, account: &'a str) -> GrantRevokeRequest<'a> {
        GrantRevokeRequest {
            account,
            revoke_id: &self.revoke_id,
            module: &self.module,
            grant_id: &self.grant_id,
            granted_at_ms: self.granted_at_ms,
            requested_at_ms: self.requested_at_ms,
            device_checked: matches!(self.check, Some(Check::Device)),
            fleet: self.fleet.as_ref().map(|fleet| ReviewedGrantRevoke {
                grant_id: &fleet.grant_id,
                row_key: &fleet.row_key,
                // The event names a reviewed pair, not a fleet identity.
                fleet_id: None,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pinned_local_event_and_checked_fleet_shape_keep_their_scope() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../credentials-module/tests/fixtures/cingulate/served-revoke-this-computer.json"
        ))
        .unwrap();
        let event =
            Request::parse(&serde_json::to_vec(&fixture["durable_event"]).unwrap()).unwrap();
        let local = event.for_account("fixture");
        assert_eq!((local.module, local.grant_id), ("plexus", "provider-row"));
        assert!(local.fleet.is_none());
        assert!(!local.device_checked);

        let event = Request::parse(
            &serde_json::to_vec(&json!({
                "revoke_id": "punctuation-not-a-sequence!", "module": "claustrum",
                "grant_id": "fleet:row", "requested_at_ms": 4, "check": "device",
                "fleet": {"scope": "all_computers", "grant_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                          "row_key": "row", "future_field": true},
                "future_field": {"value": 0}
            }))
            .unwrap(),
        )
        .unwrap();
        let checked = event.for_account("fixture");
        assert!(checked.device_checked);
        assert!(checked.granted_at_ms.is_none());
        let reviewed = checked.fleet.unwrap();
        assert_eq!(reviewed.row_key, "row");
        assert!(reviewed.fleet_id.is_none());
    }

    #[test]
    fn invalid_known_members_never_fall_back_to_a_local_request() {
        let request = json!({
            "revoke_id": "opaque", "module": "claustrum", "grant_id": "fleet:row", "requested_at_ms": 0
        });
        for (field, invalid) in [
            ("fleet", json!(null)),
            ("fleet", json!(false)),
            (
                "fleet",
                json!({"scope":"this_computer", "grant_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "row_key":"row"}),
            ),
            (
                "fleet",
                json!({"scope":"all_computers", "grant_id":"Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "row_key":"row"}),
            ),
            (
                "fleet",
                json!({"scope":"all_computers", "grant_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}),
            ),
            ("check", json!(null)),
            ("check", json!("operator")),
            ("granted_at_ms", json!(null)),
            ("requested_at_ms", json!("0")),
        ] {
            let mut event = request.clone();
            event[field] = invalid;
            let bytes = serde_json::to_vec(&event).unwrap();
            assert!(Request::parse(&bytes).is_none(), "invalid {field}");
            assert_eq!(diagnostic_id(&bytes).as_deref(), Some("opaque"));
        }
        for (id, accepted) in [
            ("a".repeat(64), true),
            ("a".repeat(65), false),
            ("é".into(), false),
            ("".into(), false),
        ] {
            let mut event = request.clone();
            event["revoke_id"] = json!(id);
            let bytes = serde_json::to_vec(&event).unwrap();
            assert_eq!(Request::parse(&bytes).is_some(), accepted);
            assert_eq!(diagnostic_id(&bytes).is_some(), accepted);
        }
    }
}
