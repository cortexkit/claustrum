//! The vault's user settings schema and typed safety values.

use serde::Deserialize;
use serde_json::Value;
use subc_config::{
    Layer, LayerValue, Refusal, RefusalCode, ReviewedTuple, Schema, ValidationContext,
};

use crate::login_sharing::Input;

pub const LOGIN_SHARING: &str = "login_sharing";
pub const SECRETS_SYNC: &str = "secrets_sync";
pub const MEDIA_KEYS_FOR_NEW_KEYS: &str = "media_keys_for_new_keys";
pub const TERMINAL_WIDENING: &str = "terminal_widening";
pub const MEMBERS: [&str; 4] = [
    LOGIN_SHARING,
    SECRETS_SYNC,
    MEDIA_KEYS_FOR_NEW_KEYS,
    TERMINAL_WIDENING,
];

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize, serde::Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum MediaKeysForNewKeys {
    #[default]
    Automatic,
    Ask,
}

impl MediaKeysForNewKeys {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Automatic => "automatic",
            Self::Ask => "ask",
        }
    }

    pub(crate) fn from_stored(value: Option<&str>) -> Self {
        match value {
            None | Some("automatic") => Self::Automatic,
            Some(_) => Self::Ask,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalWidening {
    #[default]
    Allowed,
    Approve,
}

impl TerminalWidening {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Approve => "approve",
        }
    }

    pub(crate) fn from_stored(value: Option<&str>) -> Self {
        match value {
            None | Some("allowed") => Self::Allowed,
            Some(_) => Self::Approve,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
pub struct SafetySettings {
    pub media_keys_for_new_keys: MediaKeysForNewKeys,
    pub terminal_widening: TerminalWidening,
}

impl SafetySettings {
    pub const STRICT: Self = Self {
        media_keys_for_new_keys: MediaKeysForNewKeys::Ask,
        terminal_widening: TerminalWidening::Approve,
    };

    /// The settings that count on this computer. `merged` is what the settings library
    /// makes of all layers: this computer's own value wins there whenever it has one. A
    /// relaxed one would then let through what the person closed for all computers, and a
    /// key added here reaches the others by sync. So the stricter of both values counts.
    pub fn in_force(merged: Self, fleet: Option<&[u8]>) -> Result<Self, Refusal> {
        let Some(bytes) = fleet else {
            return Ok(merged);
        };
        let fleet: Config = serde_json::from_slice(bytes).map_err(|_| invalid("/".to_owned()))?;
        Ok(Self {
            media_keys_for_new_keys: merged
                .media_keys_for_new_keys
                .max(fleet.media_keys_for_new_keys),
            terminal_widening: merged.terminal_widening.max(fleet.terminal_widening),
        })
    }
}

pub fn schema() -> Value {
    serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "Credential Vault",
        "type": "object", "unevaluatedProperties": false,
        "properties": {
            // Login sharing controls only this computer's own logins.
            "login_sharing": {
                "type": "boolean", "default": true,
                "title": "Share logins with paired computers",
                "description": "Turn off to stop sharing this computer's logins and remove the logins it received from your other computers. This also stops the sync of saved keys and secrets.",
                "x-ck-apply": "live", "x-ck-layers": ["user"],
                // An approval card marks turning it on as loosening a protection.
                "x-ck-bound": "lower_only", "x-ck-ordering": [false, true],
                // An everyday choice, shown even at the Settings page's simplest level.
                "x-ck-level": "simple",
                // Sharing needs Connected Devices. Apps use the requirement to say why.
                "x-ck-requires": ["connected-devices/v1"]
            },
            "secrets_sync": {
                "type": "boolean", "default": true,
                "title": "Sync saved keys and secrets between your computers",
                "description": "Turn off to stop sending and receiving updates to saved keys and secrets without turning off login sharing.",
                "x-ck-apply": "live", "x-ck-layers": ["user"],
                "x-ck-fleet": true, "x-ck-bound": "lower_only", "x-ck-ordering": [false, true]
            },
            // Both safety settings are fleet-wide so the most relaxed computer
            // cannot decide what reaches the others. `SafetySettings::in_force` keeps
            // this computer's own value from loosening them.
            "media_keys_for_new_keys": {
                "type": "string", "enum": ["automatic", "ask"], "default": "automatic",
                "title": "Voice and media keys",
                "description": "Choose whether a new provider key joins the voice-and-media group at once or asks first; keys you already have keep their groups. If you set this for all your computers, this computer's own value counts only when it is stricter.",
                "x-ck-bound": "raise_only", "x-ck-ordering": ["automatic", "ask"],
                "x-ck-apply": "live", "x-ck-layers": ["user"],
                "x-ck-fleet": true,
                "x-ck-safety": {
                    "open": {"value": "automatic", "line": "New provider keys can pay for voice and media"},
                    "balanced": {"value": "automatic", "line": "New provider keys can pay for voice and media"},
                    "careful": {"value": "automatic", "line": "New provider keys can pay for voice and media"},
                    "locked": {"value": "ask", "line": "Each new provider key asks before it pays for voice and media"}
                }
            },
            "terminal_widening": {
                "type": "string", "enum": ["allowed", "approve"], "default": "allowed",
                "title": "Approval for ck auth changes that widen access",
                "description": "Choose whether ck auth changes that give something new access apply at once or wait until you verify it's you. If you set this for all your computers, this computer's own value counts only when it is stricter.",
                "x-ck-bound": "raise_only", "x-ck-ordering": ["allowed", "approve"],
                "x-ck-apply": "live", "x-ck-layers": ["user"],
                "x-ck-fleet": true,
                "x-ck-safety": {
                    "open": {"value": "allowed", "line": "Access changes from ck auth apply at once"},
                    "balanced": {"value": "allowed", "line": "Access changes from ck auth apply at once"},
                    "careful": {"value": "approve", "line": "Access changes from ck auth wait until you verify it's you"},
                    // The value is the same as at Careful: the vault asks the service, and at
                    // Locked the service lets nobody but the app confirm.
                    "locked": {"value": "approve", "line": "Access changes from ck auth are refused; only the Alfonso app can make them"}
                }
            }
        }
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default = "enabled", rename = "login_sharing")]
    _login_sharing: bool,
    #[serde(default = "enabled", rename = "secrets_sync")]
    _secrets_sync: bool,
    #[serde(default)]
    media_keys_for_new_keys: MediaKeysForNewKeys,
    #[serde(default)]
    terminal_widening: TerminalWidening,
}

fn enabled() -> bool {
    true
}

/// Review immutable user bytes without consulting the filesystem or process state.
pub fn review_input(input: &Input) -> Result<ReviewedTuple, Refusal> {
    review_layers(input, None)
}

/// Review the daemon's immutable user and fleet snapshots, in precedence order.
pub fn review_layers(user: &Input, fleet: Option<&[u8]>) -> Result<ReviewedTuple, Refusal> {
    let pre_validation = || invalid("/login_sharing".to_owned());
    let user = match user {
        Input::Missing => None,
        Input::Unreadable(_) => return Err(pre_validation()),
        Input::Bytes(bytes) => {
            let text = std::str::from_utf8(bytes).map_err(|_| pre_validation())?;
            let json = subc_jsonc::jsonc_to_json(text).map_err(|_| pre_validation())?;
            Some(parse_document(json.as_bytes(), "/login_sharing")?)
        }
    };
    let schema = Schema::new(schema())?;
    let context = ValidationContext::new(crate::MODULE_ID, None);
    let mut layers = Vec::new();
    if let Some(bytes) = fleet {
        let value = parse_document(bytes, "/")?;
        // Check the whole fleet document before review_tuple drops overridden values.
        schema.validate_layer(Layer::Fleet, &value, &context)?;
        layers.push(LayerValue::new(Layer::Fleet, value));
    }
    if let Some(value) = user {
        layers.push(LayerValue::new(Layer::User, value));
    }
    schema.review_tuple(&layers, &context)
}

fn invalid(path: String) -> Refusal {
    Refusal::new(RefusalCode::ValueInvalid, path, None)
}

fn parse_document(bytes: &[u8], malformed_path: &str) -> Result<Value, Refusal> {
    let malformed = || invalid(malformed_path.to_owned());
    let value: Value = serde_json::from_slice(bytes).map_err(|_| malformed())?;
    let object = value.as_object().ok_or_else(malformed)?;
    for (name, value) in object {
        let accepted = match name.as_str() {
            LOGIN_SHARING | SECRETS_SYNC => value.is_boolean(),
            MEDIA_KEYS_FOR_NEW_KEYS => matches!(value.as_str(), Some("automatic" | "ask")),
            TERMINAL_WIDENING => matches!(value.as_str(), Some("allowed" | "approve")),
            _ => false,
        };
        if !accepted {
            return Err(invalid(format!(
                "/{}",
                name.replace('~', "~0").replace('/', "~1")
            )));
        }
    }
    // A generic JSON value would silently overwrite a duplicate member.
    serde_json::from_slice::<Config>(bytes).map_err(|_| malformed())?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_safety_choice_uses_balanced_defaults() {
        let schema = schema();
        let effective = review_input(&Input::Missing).unwrap().effective;
        for (name, setting) in schema["properties"].as_object().unwrap() {
            if let Some(levels) = setting.get("x-ck-safety") {
                let balanced = &levels["balanced"]["value"];
                assert!(!balanced.is_null(), "{name} has no Balanced value");
                assert_eq!(&setting["default"], balanced, "{name} schema default");
                assert_eq!(&effective[name], balanced, "{name} without a settings file");
            }
        }
        let defaults = SafetySettings::default();
        let actual: SafetySettings = serde_json::from_value(effective).unwrap();
        assert_eq!(actual, defaults);
        let absent = SafetySettings {
            media_keys_for_new_keys: MediaKeysForNewKeys::from_stored(None),
            terminal_widening: TerminalWidening::from_stored(None),
        };
        assert_eq!(absent, defaults);
    }

    #[test]
    fn a_local_safety_value_can_tighten_the_one_for_all_computers_but_not_loosen_it() {
        let safety = |local: Option<&str>, fleet: Option<&str>| {
            let document = |media: &str, terminal: &str| {
                format!(
                    r#"{{"media_keys_for_new_keys":"{media}","terminal_widening":"{terminal}"}}"#
                )
            };
            let both = |level: &str| match level {
                "relaxed" => document("automatic", "allowed"),
                _ => document("ask", "approve"),
            };
            let user = local.map_or(Input::Missing, |level| {
                Input::Bytes(both(level).into_bytes())
            });
            let fleet = fleet.map(both);
            let fleet = fleet.as_deref().map(str::as_bytes);
            let merged = review_layers(&user, fleet).unwrap().effective;
            SafetySettings::in_force(serde_json::from_value(merged).unwrap(), fleet).unwrap()
        };
        let (relaxed, strict) = (Some("relaxed"), Some("strict"));
        for (local, fleet, expected) in [
            (relaxed, strict, SafetySettings::STRICT),
            (strict, relaxed, SafetySettings::STRICT),
            (None, strict, SafetySettings::STRICT),
            (strict, None, SafetySettings::STRICT),
            (relaxed, relaxed, SafetySettings::default()),
            (relaxed, None, SafetySettings::default()),
            (None, None, SafetySettings::default()),
        ] {
            assert_eq!(safety(local, fleet), expected, "{local:?} {fleet:?}");
        }
        // Each setting counts for itself, and one that isn't set for all stays local.
        let user = Input::Bytes(br#"{"media_keys_for_new_keys":"ask"}"#.to_vec());
        let fleet = br#"{"terminal_widening":"approve"}"#.as_slice();
        let merged = review_layers(&user, Some(fleet)).unwrap().effective;
        let merged = serde_json::from_value(merged).unwrap();
        assert_eq!(
            SafetySettings::in_force(merged, Some(fleet)).unwrap(),
            SafetySettings::STRICT
        );
    }

    // The Safety level picker drives both settings through the per-level marks,
    // so each level must name a value the setting itself accepts, and the levels
    // must never step back down the setting's own strictness order.
    #[test]
    fn safety_marks_use_known_values_and_never_step_down() {
        let schema = schema();
        for name in [MEDIA_KEYS_FOR_NEW_KEYS, TERMINAL_WIDENING] {
            let setting = &schema["properties"][name];
            let ordering: Vec<String> =
                serde_json::from_value(setting["x-ck-ordering"].clone()).unwrap();
            let safety = setting["x-ck-safety"]
                .as_object()
                .unwrap_or_else(|| panic!("{name} has no x-ck-safety marks"));
            let mut levels: Vec<&str> = safety.keys().map(String::as_str).collect();
            levels.sort_unstable();
            assert_eq!(
                levels,
                vec!["balanced", "careful", "locked", "open"],
                "{name} must mark exactly the four safety levels",
            );
            let rank = |value: &str| {
                ordering
                    .iter()
                    .position(|member| member == value)
                    .unwrap_or_else(|| panic!("{name} marks an unknown value {value:?}"))
            };
            let mut previous = 0;
            for level in ["open", "balanced", "careful", "locked"] {
                let marked = &safety[level];
                let value = marked["value"]
                    .as_str()
                    .unwrap_or_else(|| panic!("{name}/{level} has no string value"));
                assert!(
                    setting["enum"]
                        .as_array()
                        .expect("{name} has no enum")
                        .iter()
                        .any(|member| member.as_str() == Some(value)),
                    "{name}/{level} value {value:?} is not a member of the setting enum",
                );
                let here = rank(value);
                assert!(
                    here >= previous,
                    "{name}/{level} value {value:?} steps down the x-ck-ordering",
                );
                previous = here;
            }
        }
    }
}
