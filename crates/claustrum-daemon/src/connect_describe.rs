//! Project exactly the catalog information that a Connect row can display.

use credentials_core::{refresh_adapters::mcp, store::CatalogConnections};
use serde_json::{json, Map, Value};

pub(crate) use crate::secret_phone::OP_CONNECT_DESCRIBE as OP;

pub(crate) fn reply(
    providers: &[String],
    resources: Option<&[String]>,
    connected: &CatalogConnections,
) -> Value {
    let list = crate::login_daemon::providers_with_media_choice(connected.media_keys_for_new_keys);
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
                    if let Some(note) = row.get("note") {
                        value["note"] = note.clone();
                    }
                    if let Some(choice) = row.get("media_choice") {
                        value["media_choice"] = choice.clone();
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

#[cfg(test)]
mod tests {
    use super::*;
    use credentials_core::settings::MediaKeysForNewKeys;
    use std::collections::BTreeSet;

    #[test]
    fn note_is_beside_key_url_on_google_and_absent_on_every_other_provider() {
        const GOOGLE_NOTE: &str = "Without billing, Google may use what you send to improve its products, except in the EEA, Switzerland and the UK.";
        let list = crate::login_daemon::providers();
        let ids: BTreeSet<String> = list["providers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["provider"].as_str().unwrap().to_owned())
            .collect();
        let ids: Vec<String> = ids.into_iter().collect();
        let connected = CatalogConnections {
            providers: BTreeSet::new(),
            resources: BTreeSet::new(),
            media_keys_for_new_keys: MediaKeysForNewKeys::Automatic,
        };
        let mut checked = 0;
        for chunk in ids.chunks(32) {
            let reply = reply(chunk, None, &connected);
            let providers = reply["providers"].as_object().unwrap();
            for (id, value) in providers {
                checked += 1;
                if id == "google" {
                    assert_eq!(value["mode"], "key");
                    assert_eq!(value["note"], GOOGLE_NOTE);
                    assert!(value.get("key_url").is_some());
                } else {
                    assert!(value.get("note").is_none(), "{id} carried note: {value}");
                }
            }
        }
        assert_eq!(checked, ids.len());
    }

    /// A phone's deposit can't carry the choice, so the app must know beforehand that the vault
    /// keeps the key out of the voice-and-media group.
    #[test]
    fn a_media_key_says_beforehand_that_the_group_is_a_choice() {
        let ids = ["elevenlabs", "voyage"].map(str::to_owned);
        for (setting, said) in [
            (MediaKeysForNewKeys::Automatic, None),
            (MediaKeysForNewKeys::Ask, Some(&json!(true))),
        ] {
            let connected = CatalogConnections {
                providers: BTreeSet::new(),
                resources: BTreeSet::new(),
                media_keys_for_new_keys: setting,
            };
            let reply = reply(&ids, None, &connected);
            assert_eq!(reply["providers"]["elevenlabs"].get("media_choice"), said);
            assert!(reply["providers"]["voyage"].get("media_choice").is_none());
        }
    }
}
