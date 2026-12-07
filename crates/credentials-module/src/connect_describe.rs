//! Project exactly the catalog information that a Connect row can display.

use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

pub(crate) use crate::secret_phone::OP_CONNECT_DESCRIBE as OP;

pub(crate) fn reply(providers: &[String], connected: &BTreeSet<String>) -> Value {
    let list = crate::login_daemon::providers();
    let rows = list["providers"]
        .as_array()
        .expect("catalog providers is an array");
    let providers: Map<String, Value> = providers.iter().map(|id| {
        let mut matching = rows.iter().filter(|row| row["provider"].as_str() == Some(id));
        let row = matching.clone().find(|row| row["mode"] == "key").or_else(|| matching.next());
        let description = match row {
            Some(row) => {
                let mut value = json!({"connected":connected.contains(id),"display_name":row["display_name"],"mode":row["mode"]});
                if row["fields"].as_array().is_some_and(|fields| fields.len() > 1) {
                    value["fields"] = row["fields"].clone();
                }
                value
            }
            None => json!({"unknown":true}),
        };
        (id.clone(), description)
    }).collect();
    json!({"providers":providers})
}
