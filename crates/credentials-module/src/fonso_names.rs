//! What people call a Fonso, for the questions they answer at "Verify it's you".
//!
//! The names come from Agents and Projects alone. A caller of the vault can't supply one,
//! because it could then choose words in the question that its own request depends on.

use std::{
    collections::{BTreeSet, HashMap},
    time::Duration,
};

use serde_json::{json, Value};

use crate::{
    federation::{management_surface, OutboundClient, RouteCall},
    ReadSurface,
};

/// How long the question to the person may wait for the Fonso's name.
const NAME_LOOKUP_LIMIT: Duration = Duration::from_secs(2);

/// What Agents and Projects calls these Fonsos. A name only helps the person to recognise
/// the Fonso, so no answer in time gives no names and never stops an approval.
pub(crate) async fn fonso_names(
    surface: &ReadSurface,
    client: Option<&OutboundClient>,
    ids: &BTreeSet<String>,
) -> HashMap<String, String> {
    let reply = tokio::time::timeout(NAME_LOOKUP_LIMIT, ask_fonso_names(surface, client)).await;
    let Ok(Some(reply)) = reply else {
        return HashMap::new();
    };
    let rows: Vec<(&str, &str)> = reply["agents"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| {
            Some((
                row["agentId"].as_str()?,
                row["displayName"].as_str()?.trim(),
            ))
        })
        .collect();
    let end = |id: &str| id.chars().rev().take(4).collect::<String>();
    ids.iter()
        .filter_map(|id| {
            let (_, name) = rows.iter().find(|(row, _)| row == id)?;
            // The question shows a name and the end of an id. If another Fonso has both,
            // only the whole id tells them apart.
            let unique = !rows
                .iter()
                .any(|(other, called)| other != id && called == name && end(other) == end(id));
            unique.then(|| (id.clone(), (*name).to_owned()))
        })
        .collect()
}

async fn ask_fonso_names(
    #[allow(unused_variables)] surface: &ReadSurface,
    client: Option<&OutboundClient>,
) -> Option<Value> {
    let call = RouteCall {
        target: management_surface("entorhinal"),
        prelude: None,
        request: json!({"method": "agent.fleet_identity", "params": {}}),
    };
    #[cfg(test)]
    if let Some(stub) = surface.fonsos.get() {
        return stub(call).await.ok();
    }
    client?
        .call("entorhinal-fonso-names", call, NAME_LOOKUP_LIMIT)
        .await
        .ok()
}
