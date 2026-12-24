//! Reads where a Fonso lives from an `agent.where` answer of Agents and Projects
//! (`entorhinal`). Every decision that depends on the place uses this one reading.

use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Residence {
    HeldHere,
    /// No claim exists at epoch 0. A computer that never shared its Fonsos answers this,
    /// so the Fonso lives here.
    Unshared,
    /// Another computer or an archive holds the Fonso.
    Elsewhere,
    Moving,
    /// Usual for a short time after a start, until the shared records are read.
    Unconfirmed,
    Unknown,
    /// The place is known, but no computer holds the Fonso.
    NoHolder,
}

impl Residence {
    pub(crate) fn read(place: &Value) -> Self {
        if place["stale"] == true {
            return Self::Unconfirmed;
        }
        if place["known"] != true || place["stale"] != false {
            return Self::Unknown;
        }
        if !place["moving"].is_null() {
            return Self::Moving;
        }
        match place["status"].as_str() {
            Some("held_here") => Self::HeldHere,
            Some("unclaimed") if place["epoch"] == 0 => Self::Unshared,
            Some("held_elsewhere" | "archived") => Self::Elsewhere,
            _ => Self::NoHolder,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn agent_residence_trusts_only_a_fresh_and_known_place() {
        let base = json!({"known": true, "stale": false, "status": "held_here", "epoch": 1});
        let with = |member: &str, value: Value| {
            let mut place = base.clone();
            place[member] = value;
            Residence::read(&place)
        };
        assert_eq!(Residence::read(&base), Residence::HeldHere);
        assert_eq!(with("stale", json!(true)), Residence::Unconfirmed);
        assert_eq!(with("stale", Value::Null), Residence::Unknown);
        assert_eq!(with("known", json!(false)), Residence::Unknown);
        assert_eq!(with("moving", json!({"side": "source"})), Residence::Moving);
        assert_eq!(
            with("status", json!("held_elsewhere")),
            Residence::Elsewhere
        );
        assert_eq!(with("status", json!("archived")), Residence::Elsewhere);
        assert_eq!(with("status", json!("lent")), Residence::NoHolder);
        assert_eq!(with("status", json!("unclaimed")), Residence::NoHolder);
        let unshared = json!({"known": true, "stale": false, "status": "unclaimed", "epoch": 0});
        assert_eq!(Residence::read(&unshared), Residence::Unshared);
        // The daemon's answer for a request it dropped.
        assert_eq!(
            Residence::read(&json!({"outcome": "cancelled"})),
            Residence::Unknown
        );
    }
}
