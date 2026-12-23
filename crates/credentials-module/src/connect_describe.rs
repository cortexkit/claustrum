//! Project exactly the catalog information that a Connect row can display.

use credentials_core::{refresh_adapters::mcp, store::CatalogConnections};
use serde_json::{json, Map, Value};

pub(crate) use crate::secret_phone::OP_CONNECT_DESCRIBE as OP;

pub(crate) fn reply(
    providers: &[String],
    resources: Option<&[String]>,
    connected: &CatalogConnections,
) -> Value {
    let list = crate::login_daemon::providers();
    let rows = list["providers"]
        .as_array()
        .expect("catalog providers is an array");
    let providers: Map<String, Value> = providers
        .iter()
        .map(|id| {
            let mut matching = rows
                .iter()
                .filter(|row| row["provider"].as_str() == Some(id));
            let row = matching
                .clone()
                .find(|row| row["mode"] == "key")
                .or_else(|| matching.next());
            let description = match row {
                Some(row) => {
                    let mut value = json!({"display_name":row["display_name"],"mode":row["mode"]});
                    if id != mcp::GENERIC_ADAPTER_NAME {
                        value["connected"] = json!(connected.providers.contains(id));
                    }
                    if row["fields"]
                        .as_array()
                        .is_some_and(|fields| fields.len() > 1)
                    {
                        value["fields"] = row["fields"].clone();
                    }
                    if let Some(client) = row.get("client") {
                        value["client"] = client.clone();
                    }
                    if let Some(url) = row.get("key_url") {
                        value["key_url"] = url.clone();
                    }
                    value
                }
                None => json!({"unknown":true}),
            };
            (id.clone(), description)
        })
        .collect();
    let mut reply = json!({"providers":providers});
    if let Some(resources) = resources {
        reply["resources"] = Value::Object(
            resources
                .iter()
                .map(|url| {
                    (
                        url.clone(),
                        json!({"connected": connected.resources.contains(url)}),
                    )
                })
                .collect(),
        );
    }
    reply
}
