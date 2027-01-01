//! Named forms for static credentials. These recipes do not participate in routing.

use super::{catalog_id_matches, CredentialCategory, TokenKeyField, TokenKeyFieldKind};

#[derive(Debug, Clone, Copy)]
pub struct FieldKeyProvider {
    pub key: &'static str,
    pub display_name: &'static str,
    pub default_id: &'static str,
    pub fields: &'static [TokenKeyField],
    pub categories: &'static [CredentialCategory],
}

const MAX_BOT_TOKEN_BYTES: usize = 512;
const TELEGRAM_BOT_ID_MIN_DIGITS: usize = 6;
const TELEGRAM_BOT_ID_MAX_DIGITS: usize = 20;
const TELEGRAM_SECRET_MIN_BYTES: usize = 30;
const DISCORD_TOKEN_MIN_BYTES: usize = 50;
const SLACK_TOKEN_MIN_BYTES: usize = 20;

const fn secret(name: &'static str, label: &'static str) -> TokenKeyField {
    TokenKeyField {
        name,
        label,
        kind: TokenKeyFieldKind::Secret,
        max_bytes: MAX_BOT_TOKEN_BYTES,
    }
}

pub const FIELD_KEY_PROVIDERS: &[FieldKeyProvider] = &[
    FieldKeyProvider {
        key: "telegram-bot",
        default_id: "apikey:telegram-bot",
        display_name: "Telegram bot",
        fields: &[secret("bot_token", "Bot token")],
        categories: &[CredentialCategory::ChatBot],
    },
    FieldKeyProvider {
        key: "discord-bot",
        default_id: "apikey:discord-bot",
        display_name: "Discord bot",
        fields: &[secret("bot_token", "Bot token")],
        categories: &[CredentialCategory::ChatBot],
    },
    FieldKeyProvider {
        key: "slack-bot",
        default_id: "apikey:slack-bot",
        display_name: "Slack bot",
        fields: &[
            secret("user_token", "User token (xoxp-…)"),
            secret("bot_token", "Bot token (xoxb-…)"),
            secret("app_token", "App-level token (xapp-…)"),
        ],
        categories: &[CredentialCategory::ChatBot],
    },
];

pub fn field_key_provider(key: &str) -> Option<&'static FieldKeyProvider> {
    FIELD_KEY_PROVIDERS.iter().find(|row| row.key == key)
}

pub fn field_key_provider_for_credential(id: &str) -> Option<&'static FieldKeyProvider> {
    let matches = catalog_id_matches(id);
    FIELD_KEY_PROVIDERS
        .iter()
        .find(|row| matches(row.default_id))
}

fn token_part(part: &str) -> bool {
    !part.is_empty()
        && part
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

impl FieldKeyProvider {
    pub fn valid_field(&self, field: &TokenKeyField, value: &str) -> bool {
        if value.len() > field.max_bytes {
            return false;
        }
        match (self.key, field.name) {
            ("telegram-bot", "bot_token") => value.split_once(':').is_some_and(|(id, secret)| {
                (TELEGRAM_BOT_ID_MIN_DIGITS..=TELEGRAM_BOT_ID_MAX_DIGITS).contains(&id.len())
                    && id.bytes().all(|byte| byte.is_ascii_digit())
                    && secret.len() >= TELEGRAM_SECRET_MIN_BYTES
                    && token_part(secret)
            }),
            ("discord-bot", "bot_token") => {
                let mut parts = value.split('.');
                value.len() >= DISCORD_TOKEN_MIN_BYTES
                    && parts
                        .by_ref()
                        .take(3)
                        .filter(|part| token_part(part))
                        .count()
                        == 3
                    && parts.next().is_none()
            }
            ("slack-bot", name) => {
                let prefix = match name {
                    "user_token" => "xoxp-",
                    "bot_token" => "xoxb-",
                    "app_token" => "xapp-",
                    _ => return false,
                };
                // Slack also issues rotating access tokens with the same type after `xoxe.`.
                // Standalone `xoxe-` refresh tokens are not access tokens.
                let access = value.strip_prefix("xoxe.").unwrap_or(value);
                value.len() >= SLACK_TOKEN_MIN_BYTES
                    && access.strip_prefix(prefix).is_some_and(|secret| {
                        !secret.is_empty()
                            && secret
                                .bytes()
                                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                    })
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chat_bot_token_format_lengths_include_each_boundary() {
        let accepts = |provider, field, value: &str| {
            let row = field_key_provider(provider).unwrap();
            let field = row.fields.iter().find(|f| f.name == field).unwrap();
            row.valid_field(field, value)
        };
        for (digits, secret, valid) in [
            (5, 30, false),
            (6, 30, true),
            (20, 30, true),
            (21, 30, false),
            (6, 29, false),
        ] {
            let value = format!("{}:{}", "0".repeat(digits), "_".repeat(secret));
            assert_eq!(accepts("telegram-bot", "bot_token", &value), valid);
        }
        for (len, valid) in [(49, false), (50, true), (512, true), (513, false)] {
            let value = format!("a.b.{}", "_".repeat(len - 4));
            assert_eq!(accepts("discord-bot", "bot_token", &value), valid);
        }
        for (field, prefix) in [
            ("user_token", "xoxp-"),
            ("bot_token", "xoxb-"),
            ("app_token", "xapp-"),
        ] {
            for (len, valid) in [(19, false), (20, true), (512, true), (513, false)] {
                let value = format!("{prefix}{}", "z".repeat(len - prefix.len()));
                assert_eq!(accepts("slack-bot", field, &value), valid);
            }
            let rotating = format!("xoxe.{prefix}{}", "test".repeat(5));
            assert!(accepts("slack-bot", field, &rotating));
            assert!(!accepts(
                "slack-bot",
                field,
                &format!("xoxe-{}", "test".repeat(5))
            ));
        }
    }

    #[test]
    fn chat_bot_field_catalog_is_not_a_routing_catalog() {
        for row in FIELD_KEY_PROVIDERS {
            let id = format!("{}:work", row.default_id);
            assert_eq!(
                field_key_provider_for_credential(&id).map(|p| p.key),
                Some(row.key)
            );
            assert_eq!(super::super::category_defaults(&id), ["chat-bot"]);
            assert!(super::super::api_key_provider_for_credential(&id).is_none());
            assert!(super::super::default_provider_ids(&id).is_empty());
            assert!(super::super::serves_for(&id).is_empty());
            assert!(row
                .fields
                .iter()
                .all(|field| field.kind == TokenKeyFieldKind::Secret));
        }
        assert!(field_key_provider_for_credential("apikey:telegram-bot-other").is_none());
    }
}
