//! The vault's user settings schema and typed safety values.

use serde::Deserialize;
use serde_json::Value;
use subc_config::{
    Layer, LayerValue, Refusal, RefusalCode, ReviewedTuple, Schema, ValidationContext,
};

use crate::login_sharing::Input;

pub const LOGIN_SHARING: &str = "login_sharing";
pub const MEDIA_KEYS_FOR_NEW_KEYS: &str = "media_keys_for_new_keys";
pub const TERMINAL_WIDENING: &str = "terminal_widening";
pub const MEMBERS: [&str; 3] = [LOGIN_SHARING, MEDIA_KEYS_FOR_NEW_KEYS, TERMINAL_WIDENING];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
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
}

pub fn schema() -> Value {
    serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "Credential Vault",
        "type": "object", "unevaluatedProperties": false,
        "properties": {
            "login_sharing": {
                "type": "boolean", "default": true,
                "title": "Share logins with paired computers",
                "description": "Turn off to stop sharing this computer's logins and remove the logins it received from your other computers.",
                "x-ck-apply": "live", "x-ck-layers": ["user"],
                // An everyday choice, shown even at the Settings page's simplest level.
                "x-ck-level": "simple",
                // Sharing needs Connected Devices. Apps use the requirement to say why.
                "x-ck-requires": ["connected-devices/v1"]
            },
            "media_keys_for_new_keys": {
                "type": "string", "enum": ["automatic", "ask"], "default": "automatic",
                "title": "Voice and media keys",
                "description": "Choose whether a new provider key joins the voice-and-media group at once or asks first; keys you already have keep their groups.",
                "x-ck-bound": "raise_only", "x-ck-ordering": ["automatic", "ask"],
                "x-ck-apply": "live", "x-ck-layers": ["user"]
            },
            "terminal_widening": {
                "type": "string", "enum": ["allowed", "approve"], "default": "allowed",
                "title": "Approval for ck auth changes that widen access",
                "description": "Choose whether ck auth changes that give something new access apply at once or wait for this computer's check.",
                "x-ck-bound": "raise_only", "x-ck-ordering": ["allowed", "approve"],
                "x-ck-apply": "live", "x-ck-layers": ["user"]
            }
        }
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default = "enabled", rename = "login_sharing")]
    _login_sharing: bool,
    #[serde(default, rename = "media_keys_for_new_keys")]
    _media_keys_for_new_keys: MediaKeysForNewKeys,
    #[serde(default, rename = "terminal_widening")]
    _terminal_widening: TerminalWidening,
}

fn enabled() -> bool {
    true
}

/// Review immutable user bytes without consulting the filesystem or process state.
pub fn review_input(input: &Input) -> Result<ReviewedTuple, Refusal> {
    let invalid = |path| Refusal::new(RefusalCode::ValueInvalid, path, None);
    let pre_validation = || invalid("/login_sharing".to_owned());
    let layers = match input {
        Input::Missing => vec![],
        Input::Unreadable(_) => return Err(pre_validation()),
        Input::Bytes(bytes) => {
            let text = std::str::from_utf8(bytes).map_err(|_| pre_validation())?;
            let json = subc_jsonc::jsonc_to_json(text).map_err(|_| pre_validation())?;
            let value: Value = serde_json::from_str(&json).map_err(|_| pre_validation())?;
            let object = value.as_object().ok_or_else(pre_validation)?;
            for (name, value) in object {
                let accepted = match name.as_str() {
                    LOGIN_SHARING => value.is_boolean(),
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
            serde_json::from_str::<Config>(&json).map_err(|_| pre_validation())?;
            vec![LayerValue::new(Layer::User, value)]
        }
    };
    Schema::new(schema())?.review_tuple(&layers, &ValidationContext::new(crate::MODULE_ID, None))
}
