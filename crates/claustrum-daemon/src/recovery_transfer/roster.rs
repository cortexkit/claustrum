use std::collections::{BTreeMap, BTreeSet};

use credentials_core::{
    federation::is_lower_hex_16_bytes,
    recovery_transfer::{clean_computer_name, Endpoint},
};
use serde_json::Value;

use super::EvidenceError;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Computer {
    pub(super) endpoint: Endpoint,
    pub(super) raw_name: String,
}

#[derive(PartialEq, Eq)]
struct Row {
    machine: String,
    raw_name: Option<String>,
    clean_name: Option<String>,
    connected: bool,
}

impl Row {
    fn decode(value: &Value, own: bool) -> Option<(&str, Self)> {
        let fingerprint = value
            .get("fingerprint")?
            .as_str()
            .filter(|s| is_lower_hex_16_bytes(s))?;
        let machine = value
            .get("machine_id")?
            .as_str()
            .filter(|s| is_lower_hex_16_bytes(s))?;
        let connected = own || value.get("connected")?.as_bool()?;
        let raw_name = value.get("name").and_then(Value::as_str);
        Some((
            fingerprint,
            Self {
                machine: machine.into(),
                raw_name: raw_name.map(str::to_owned),
                clean_name: raw_name.and_then(clean_computer_name),
                connected,
            },
        ))
    }
}

#[derive(PartialEq, Eq)]
pub(super) struct Roster {
    own_fingerprint: String,
    rows: BTreeMap<String, Row>,
    ambiguous_names: BTreeSet<String>,
}

impl Roster {
    pub(super) fn decode(body: &Value) -> Result<Self, EvidenceError> {
        if body.get("code").is_some() || body.get("error").is_some() {
            return Err(EvidenceError::Unavailable);
        }
        let (own_fp, own) = body
            .get("self")
            .and_then(|own| Row::decode(own, true))
            .ok_or(EvidenceError::Unavailable)?;
        let mut rows = BTreeMap::from([(own_fp.to_owned(), own)]);
        let mut machines = BTreeSet::from([rows[own_fp].machine.clone()]);
        let peers = body
            .get("computers")
            .and_then(Value::as_array)
            .ok_or(EvidenceError::Unavailable)?;
        for peer in peers {
            let (fp, row) = Row::decode(peer, false).ok_or(EvidenceError::Ineligible)?;
            if !machines.insert(row.machine.clone()) || rows.insert(fp.into(), row).is_some() {
                return Err(EvidenceError::Ineligible);
            }
        }
        let mut names = BTreeSet::new();
        let ambiguous_names = rows
            .values()
            .filter_map(|row| row.clean_name.as_ref())
            .filter(|name| !names.insert(*name))
            .cloned()
            .collect();
        Ok(Self {
            own_fingerprint: own_fp.into(),
            rows,
            ambiguous_names,
        })
    }

    pub(super) fn computer(
        &self,
        fingerprint: &str,
        machine: &str,
        own: bool,
    ) -> Result<Computer, EvidenceError> {
        let row = self
            .rows
            .get(fingerprint)
            .filter(|row| {
                row.machine == machine
                    && (fingerprint == self.own_fingerprint) == own
                    && row.connected
            })
            .ok_or(EvidenceError::Ineligible)?;
        let name = row
            .clean_name
            .as_ref()
            .filter(|name| !self.ambiguous_names.contains(*name))
            .ok_or(EvidenceError::Ineligible)?;
        Ok(Computer {
            raw_name: row.raw_name.clone().ok_or(EvidenceError::Ineligible)?,
            endpoint: Endpoint {
                computer: format!("fed-computer:{fingerprint}"),
                machine_id: row.machine.clone(),
                name: name.clone(),
            },
        })
    }
}
