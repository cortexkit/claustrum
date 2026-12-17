//! Shared, content-redacted resolution of the computer's login-sharing setting.

use std::path::{Path, PathBuf};

use serde::Deserialize;

pub fn config_path() -> Result<PathBuf, cortexkit_paths::PathsError> {
    cortexkit_paths::cortexkit_config_dir().map(|dir| dir.join("claustrum.jsonc"))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Input {
    Missing,
    Bytes(Vec<u8>),
    Unreadable(std::io::ErrorKind),
}

/// Older daemons without `config.gate` need a direct file reader. With the gate,
/// only delivered snapshots are authoritative; a refusal never permits this read.
pub fn read_input(path: &Path) -> Input {
    match std::fs::read(path) {
        Ok(bytes) => Input::Bytes(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Input::Missing,
        Err(error) => Input::Unreadable(error.kind()),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolution {
    Default,
    File(bool),
    Invalid(String),
}

impl Resolution {
    pub fn value(&self) -> Option<bool> {
        match self {
            Self::Default => Some(true),
            Self::File(value) => Some(*value),
            Self::Invalid(_) => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default = "enabled")]
    login_sharing: bool,
    // The legacy file may contain these members, but only a daemon-approved
    // view can change their recorded values.
    #[serde(rename = "secrets_sync")]
    _secrets_sync: Option<serde::de::IgnoredAny>,
    #[serde(rename = "media_keys_for_new_keys")]
    _media_keys_for_new_keys: Option<serde::de::IgnoredAny>,
    #[serde(rename = "terminal_widening")]
    _terminal_widening: Option<serde::de::IgnoredAny>,
}

fn enabled() -> bool {
    true
}

/// Reasons contain only a location or a fixed error category, never input text.
pub fn resolve(input: &Input) -> Resolution {
    let bytes = match input {
        Input::Missing => return Resolution::Default,
        Input::Unreadable(kind) => {
            return Resolution::Invalid(format!("unreadable at / ({kind:?})"));
        }
        Input::Bytes(bytes) => bytes,
    };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Resolution::Invalid("invalid UTF-8 at /".into());
    };
    let Ok(json) = subc_jsonc::jsonc_to_json(text) else {
        return Resolution::Invalid("invalid JSONC at /".into());
    };
    // Serde structs also accept positional arrays, including [] with all defaults.
    // Configuration is an object, so an array must not silently enable sharing.
    if !serde_json::from_str::<serde_json::Value>(&json).is_ok_and(|value| value.is_object()) {
        return Resolution::Invalid("expected configuration object at /".into());
    }
    match serde_json::from_str::<Config>(&json) {
        Ok(config) => Resolution::File(config.login_sharing),
        Err(error) => Resolution::Invalid(format!(
            "invalid configuration at line {}, column {}",
            error.line(),
            error.column()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &[(&str, bool)] = &[
        ("{}", true),
        (r#"{"login_sharing":true}"#, true),
        (r#"{"login_sharing":false}"#, false),
        (r#"{"secrets_sync":false}"#, true),
        (
            r#"{"login_sharing":false,"media_keys_for_new_keys":"ask","terminal_widening":"approve"}"#,
            false,
        ),
        (
            "{/* comment */\n\"login_sharing\": false, // comment\n}",
            false,
        ),
    ];
    const INVALID: &[&str] = &[
        r#"{"private-marker":true}"#,
        r#"{"login_sharing":"private-marker"}"#,
        "private-marker",
        "/* private-marker",
        "null",
        "[]",
        r#"{"login_sharing":null}"#,
        r#"{"login_sharing":0}"#,
        r#"{"login_sharing":false,"login_sharing":true}"#,
    ];

    #[test]
    fn login_sharing_resolver_accepts_jsonc_and_defaults() {
        assert_eq!(resolve(&Input::Missing), Resolution::Default);
        for &(text, value) in VALID {
            assert_eq!(resolve(&Input::Bytes(text.into())), Resolution::File(value));
        }
    }

    #[test]
    fn login_sharing_resolver_refuses_invalid_without_echoing_contents() {
        for &text in INVALID {
            let Resolution::Invalid(reason) = resolve(&Input::Bytes(text.into())) else {
                panic!("invalid configuration accepted");
            };
            assert!(!reason.contains("private-marker"));
            assert!(reason.contains("at "));
        }
        assert!(matches!(
            resolve(&Input::Unreadable(std::io::ErrorKind::PermissionDenied)),
            Resolution::Invalid(_)
        ));
    }

    #[test]
    fn login_sharing_legacy_reader_ignores_unapproved_safety_values() {
        let input = Input::Bytes(
            br#"{"login_sharing":false,"media_keys_for_new_keys":42,"terminal_widening":null}"#
                .to_vec(),
        );
        assert_eq!(resolve(&input), Resolution::File(false));
        assert!(crate::settings::review_input(&input).is_err());
    }

    #[test]
    fn login_sharing_schema_and_resolver_agree_on_the_same_inputs() {
        let inputs = VALID
            .iter()
            .map(|(text, _)| Input::Bytes(text.as_bytes().to_vec()))
            .chain(
                INVALID
                    .iter()
                    .map(|text| Input::Bytes(text.as_bytes().to_vec())),
            )
            .chain([
                Input::Missing,
                Input::Unreadable(std::io::ErrorKind::PermissionDenied),
                Input::Bytes(vec![0xff]),
            ]);
        for input in inputs {
            match (
                resolve(&input).value(),
                crate::settings::review_input(&input),
            ) {
                (Some(value), Ok(tuple)) => assert_eq!(tuple.effective["login_sharing"], value),
                (None, Err(_)) => {}
                other => panic!("resolver/schema disagree: {other:?}"),
            }
        }
    }
}
